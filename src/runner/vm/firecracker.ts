/**
 * Firecracker backend: one fresh KVM microVM per execution, destroyed after.
 *
 * What one `execute` does, in order (any failure ends the job before the
 * next step, and nothing ever falls back to the host):
 *
 *  1. refuse what the VM cannot enforce: unknown tool, interpreter not in the
 *     pinned image, secrets (a VM run gets none), host network, egress
 *     without the proxy, resources outside the ceilings or below the guest
 *     minimum, no cgroup delegation in production;
 *  2. read the artifact bytes once and compare them with the reviewed digest;
 *  3. re-hash the VMM binary, its compiled seccomp filter, the guest kernel
 *     and the guest rootfs against the pinned image (`guest/IMAGE.json`);
 *  4. provision a private work directory with a read-only job drive (the
 *     verified bytes, input, argv) and an empty output drive, a per-run cgroup
 *     v2 leaf around the VMM, and — for `egress-allowlist` — the same host-side
 *     allowlist proxy the sandbox uses (`egress.ts`), reached over vsock;
 *  5. boot Firecracker (`--no-api`, pinned `--seccomp-filter`, no NIC) and
 *     sample the VMM threads' seccomp mode while it runs;
 *  6. enforce the deadline and the cancel signal with SIGKILL + `cgroup.kill`;
 *  7. after the VMM exits, read the result the guest agent wrote, then
 *     destroy everything: the process must be gone, the cgroup removed (only
 *     possible when empty) and the work directory deleted. Only then is the
 *     instance attested `destroyed: true`;
 *  8. attest what was measured: guest kernel and boot id next to the host's,
 *     vCPUs/memory configured and seen, artifact digest measured inside the
 *     guest, network, seccomp program, egress decisions.
 *
 * `createVMExecutor` (`backend.ts`) then verifies that attestation against the
 * request and the pinned image (`attestation.ts`) before anything counts.
 *
 * Without `/dev/kvm`, or without the pinned assets on disk, or with an asset
 * whose digest differs, the backend reports itself unavailable with a
 * machine-readable reason and refuses every run.
 */

import { spawn, spawnSync } from 'node:child_process';
import { createHash, randomUUID } from 'node:crypto';
import { accessSync, constants, createReadStream, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, readlinkSync, realpathSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { release, tmpdir } from 'node:os';
import { isAbsolute, join } from 'node:path';
import type { VMBackend, VMBackendCapability } from './backend.js';
import { type GuestImage, type VMAttestation, type VMEgressDecision, type VMExecutionResult, type VMJobEvent, type VMRunRequest, guestImageProblems } from './contracts.js';
import { type GuestJob, type GuestResult, readResultDrive, writeJobDrive, writeOutputDrive } from './guest-protocol.js';
import { type CgroupProbe, type CgroupUsage, type RunCgroup, createRunCgroup, probeCgroupParent } from '../cgroup.js';
import { type EgressProxy, parseAllowlist, startEgressProxy } from '../egress.js';
import { seccompProfile } from '../seccomp.js';

/** Default kernel command line; the pinned image (`guest/IMAGE.json` `bootArgs`) normally supplies it. */
export const DEFAULT_BOOT_ARGS =
  'console=ttyS0 reboot=k panic=-1 pci=off ro root=/dev/vda rootfstype=squashfs init=/opt/wasla/init quiet loglevel=1 i8042.noaux i8042.nomux i8042.dumbkbd';
/** Smallest guest that boots the agent reliably (kernel + python3). */
export const VM_MIN_MEMORY_MB = 128;
/**
 * Guest memory kept outside the tool's cgroup leaf for the guest kernel, the
 * agent and the page cache it runs from. The tool's `memory.max` inside the
 * guest is `memoryMb - VM_GUEST_RESERVE_MB`, so a tool that overruns is
 * OOM-killed by the guest's memcg while the agent stays alive to report it,
 * instead of the whole guest livelocking in reclaim (no swap) until the host
 * deadline.
 */
export const VM_GUEST_RESERVE_MB = 96;
/** Host-side cgroup headroom above guest memory for the VMM itself. */
export const VMM_MEMORY_OVERHEAD_MB = 256;
/** Guest CID is fixed per VM; the host is always CID 2. */
const GUEST_CID = 3;
export const VSOCK_EGRESS_PORT = 1080;
export const GUEST_RELAY_PORT = 3128;
/**
 * `timeoutMs` is the run's total wall-clock budget, as for every other tier,
 * and the host kills the VMM when it expires. Part of the budget is reserved
 * for boot, agent setup and VM reset; the guest agent gives the tool itself
 * `timeoutMs - VM_BOOT_RESERVE_MS`, so a tool that overruns is reported as a
 * guest-side timeout before the host has to kill the VM.
 */
export const VM_BOOT_RESERVE_MS = 3_000;
/** Budgets below this cannot boot a VM and run a tool; such runs are refused. */
export const VM_MIN_TIMEOUT_MS = 5_000;

export interface VMCommand {
  /** Absolute host path of the reviewed artifact; its bytes are copied into the guest. */
  artifactPath: string;
  /** Absolute guest path of an interpreter; must be in the pinned image's `interpreters`. */
  interpreter?: string;
  args?: string[];
}

export interface FirecrackerAssets {
  firecracker: string;
  kernel: string;
  rootfs: string;
  seccompFilter: string;
}

export interface FirecrackerOptions {
  image: GuestImage;
  /** KVM device to probe. Default `/dev/kvm`. */
  kvmPath?: string;
  /** Test seam: replace the device probe. Production never sets this. */
  devicePresent?: (path: string) => boolean;
  /** Pinned files on disk. Without them the backend is unavailable (`assets-missing`). */
  assets?: FirecrackerAssets;
  bootArgs?: string;
  /** Guest interpreters the pinned image provides. */
  interpreters?: string[];
  /** Tool id -> artifact, provisioned out of band like the sandbox runner's table. */
  commands?: Record<string, VMCommand>;
  /** Parent of per-run work directories. Default `<tmpdir>/wasla-vm`. */
  workRoot?: string;
  /** Delegated cgroup v2 directory; a leaf per run holds the VMM. Required in production. */
  cgroupParent?: string;
  production?: boolean;
  ceilings?: { memoryMb: number; cpus: number };
  maxOutputBytes?: number;
  tmpfsMb?: number;
  /** Token-bucket limits on every virtio drive (bytes/s and ops/s). */
  io?: { bandwidthBytes: number; ops: number };
  /** Host-side egress proxy for `egress-allowlist` tools. */
  egress?: { enabled: boolean; allowNonPublic?: boolean };
  /**
   * Rootless jail around the VMM process (default on, required in production):
   * `bwrap` with new user, mount, PID, network, IPC, UTS and cgroup
   * namespaces, all capabilities dropped, an empty root containing only the
   * pinned assets (read-only), the run's work directory and `/dev/kvm`. A VMM
   * escape then lands in an empty filesystem with no network and no host
   * processes visible, instead of the runner user's view of the host.
   * Firecracker's root `jailer` (chroot + separate uid) is stronger still and
   * needs a root helper: an owner decision (ADR 0026). `false` disables it
   * (tests only; refused in production).
   */
  vmmJail?: { bwrapPath?: string } | false;
}

/** Paths of the pinned assets and the work directory inside the VMM jail. */
const JAIL = { firecracker: '/fc/firecracker', seccompFilter: '/fc/seccomp.bpf', kernel: '/fc/vmlinux', rootfs: '/fc/rootfs.squashfs', work: '/vm' } as const;
const NAMESPACES = ['user', 'mnt', 'pid', 'net', 'ipc', 'uts', 'cgroup'] as const;

function jailBwrap(options: Pick<FirecrackerOptions, 'vmmJail'>): string | undefined {
  if (options.vmmJail === false) return undefined;
  return options.vmmJail?.bwrapPath ?? '/usr/bin/bwrap';
}

/**
 * Proves the jail can actually be built on this host (user namespaces may be
 * restricted, e.g. by AppArmor): runs `true` inside the same namespaces.
 * The VM runner calls this once at startup and refuses to listen if it fails.
 */
export function probeVmmJail(options: Pick<FirecrackerOptions, 'vmmJail'>): { ok: boolean; reason?: string } {
  const bwrap = jailBwrap(options);
  if (!bwrap) return { ok: false, reason: 'vmm jail disabled' };
  const r = spawnSync(bwrap, ['--unshare-all', '--die-with-parent', '--cap-drop', 'ALL', '--ro-bind', '/bin', '/bin', '--ro-bind', '/usr', '/usr', '--symlink', 'usr/lib', '/lib', '--symlink', 'usr/lib64', '/lib64', '--', '/bin/true'], { timeout: 10_000, encoding: 'utf8', env: { PATH: '/usr/bin:/bin' } });
  if (r.error) return { ok: false, reason: `${bwrap}: ${r.error.message}` };
  if (r.status !== 0) return { ok: false, reason: `${bwrap} could not build the namespaces (exit ${r.status ?? r.signal}): ${(r.stderr ?? '').trim().slice(0, 300)}` };
  return { ok: true };
}

/** The VMM process below the jail launcher: the descendant exec'd as `argv0` (Firecracker renames its threads, so not by comm). */
function findVmmPid(root: number, argv0: string): number | undefined {
  const queue = [root];
  const seen = new Set<number>();
  while (queue.length > 0) {
    const pid = queue.shift()!;
    if (seen.has(pid)) continue;
    seen.add(pid);
    try {
      if (readFileSync(`/proc/${pid}/cmdline`, 'utf8').split('\0')[0] === argv0) return pid;
      for (const tid of readdirSync(`/proc/${pid}/task`)) {
        const kids = readFileSync(`/proc/${pid}/task/${tid}/children`, 'utf8').trim();
        if (kids) queue.push(...kids.split(/\s+/).map(Number));
      }
    } catch {
      /* exited meanwhile */
    }
  }
  return undefined;
}

/** Which namespaces of `pid` differ from this process's (true = isolated from the host runner). */
function namespacesOf(pid: number): Record<(typeof NAMESPACES)[number], boolean> | null {
  try {
    const out = {} as Record<(typeof NAMESPACES)[number], boolean>;
    for (const ns of NAMESPACES) out[ns] = readlinkSync(`/proc/${pid}/ns/${ns}`) !== readlinkSync(`/proc/self/ns/${ns}`);
    return out;
  } catch {
    return null;
  }
}

export function validateVMCommand(id: string, entry: VMCommand, interpreters: string[]): string[] {
  const problems: string[] = [];
  if (!entry || typeof entry !== 'object') return [`${id}: command must be an object`];
  if ((entry as unknown as { command?: unknown }).command !== undefined) problems.push(`${id}: free-form "command" is not supported`);
  if (typeof entry.artifactPath !== 'string' || !isAbsolute(entry.artifactPath)) problems.push(`${id}: artifactPath must be an absolute path`);
  if (entry.interpreter !== undefined && !interpreters.includes(entry.interpreter)) {
    problems.push(`${id}: interpreter ${String(entry.interpreter)} is not provided by the pinned guest image (${interpreters.join(', ') || 'none'})`);
  }
  if (entry.args !== undefined && (!Array.isArray(entry.args) || entry.args.some((a) => typeof a !== 'string'))) problems.push(`${id}: args must be an array of strings`);
  return problems;
}

function defaultDevicePresent(path: string): boolean {
  try {
    accessSync(path, constants.R_OK | constants.W_OK);
    return true;
  } catch {
    return false;
  }
}

const hex = (digest: string): string => `sha256:${digest}`;

/** Synchronous digest with a (path, size, mtime, inode) cache, for the capability probe only. */
const probeCache = new Map<string, { key: string; digest: string }>();
function sha256FileCached(path: string): string {
  const st = statSync(path);
  const key = `${st.size}:${st.mtimeMs}:${st.ino}`;
  const hit = probeCache.get(path);
  if (hit && hit.key === key) return hit.digest;
  const digest = hex(createHash('sha256').update(readFileSync(path)).digest('hex'));
  probeCache.set(path, { key, digest });
  return digest;
}

/** Streaming digest, re-computed for every execution. */
export function sha256FileAsync(path: string): Promise<string> {
  return new Promise((resolve, reject) => {
    const hash = createHash('sha256');
    createReadStream(path)
      .on('error', reject)
      .on('data', (chunk) => hash.update(chunk))
      .on('end', () => resolve(hex(hash.digest('hex'))));
  });
}

function assetPins(image: GuestImage, assets: FirecrackerAssets): Array<[keyof FirecrackerAssets, string, string]> {
  return [
    ['firecracker', assets.firecracker, image.vmmDigest],
    ['seccompFilter', assets.seccompFilter, image.vmmSeccompDigest],
    ['kernel', assets.kernel, image.kernelDigest],
    ['rootfs', assets.rootfs, image.rootfsDigest],
  ];
}

/** Capability probe: image pinned, KVM usable, every asset present with its pinned digest. Never boots a VM. */
export function firecrackerCapability(options: FirecrackerOptions): VMBackendCapability {
  const imageProblems = guestImageProblems(options.image);
  if (imageProblems.length > 0) {
    return { backend: 'firecracker', available: false, kvm: false, reason: 'invalid-guest-image', details: imageProblems.join('; ') };
  }
  const kvmPath = options.kvmPath ?? '/dev/kvm';
  const present = options.devicePresent ?? defaultDevicePresent;
  if (!present(kvmPath)) {
    return { backend: 'firecracker', available: false, kvm: false, reason: 'kvm-unavailable', details: `${kvmPath} is not accessible` };
  }
  const assets = options.assets;
  if (!assets) {
    return { backend: 'firecracker', available: false, kvm: true, reason: 'assets-missing', details: 'no pinned VMM, seccomp filter, kernel and rootfs configured (guest/build.sh, RUNNER_GUEST_DIR)' };
  }
  for (const [name, path, pinned] of assetPins(options.image, assets)) {
    if (typeof path !== 'string' || !isAbsolute(path) || !existsSync(path)) {
      return { backend: 'firecracker', available: false, kvm: true, reason: 'assets-missing', details: `${name} not found at ${String(path)}` };
    }
    let digest: string;
    try {
      digest = sha256FileCached(path);
    } catch (error) {
      return { backend: 'firecracker', available: false, kvm: true, reason: 'assets-missing', details: `${name} unreadable: ${(error as Error).message}` };
    }
    if (digest !== pinned) {
      return { backend: 'firecracker', available: false, kvm: true, reason: 'asset-digest-mismatch', details: `${name} is ${digest}, pinned ${pinned}` };
    }
  }
  try {
    accessSync(assets.firecracker, constants.X_OK);
  } catch {
    return { backend: 'firecracker', available: false, kvm: true, reason: 'assets-missing', details: 'firecracker binary is not executable' };
  }
  const bwrap = jailBwrap(options);
  if (bwrap) {
    try {
      accessSync(bwrap, constants.X_OK);
    } catch {
      return { backend: 'firecracker', available: false, kvm: true, reason: 'vmm-jail-unavailable', details: `${bwrap} (VMM jail) is not executable` };
    }
  }
  return { backend: 'firecracker', available: true, kvm: true };
}

function hostBootId(): string {
  return readFileSync('/proc/sys/kernel/random/boot_id', 'utf8').trim();
}

/** Seccomp mode of every thread of a process (`Seccomp:` in /proc/<pid>/task/<tid>/status). */
function seccompSample(pid: number): { threads: number; filtered: number } | null {
  try {
    const tids = readdirSync(`/proc/${pid}/task`);
    let filtered = 0;
    for (const tid of tids) {
      const status = readFileSync(`/proc/${pid}/task/${tid}/status`, 'utf8');
      if (/^Seccomp:\s+2$/m.test(status)) filtered += 1;
    }
    return { threads: tids.length, filtered };
  } catch {
    return null;
  }
}

function processGone(pid: number | undefined): boolean {
  if (!pid) return true;
  try {
    process.kill(pid, 0);
    return false;
  } catch (error) {
    return (error as NodeJS.ErrnoException).code === 'ESRCH';
  }
}

/**
 * Waits (bounded) until `pid` no longer exists. Behind the jail launcher the
 * VMM is a grandchild: when the launcher exits first, the killed VMM is
 * reparented and reaped a moment later. Never shortcuts: after `ms` the
 * caller sees `false` and does not attest destruction.
 */
async function waitGone(pid: number | undefined, ms = 5_000): Promise<boolean> {
  const until = Date.now() + ms;
  while (!processGone(pid)) {
    if (Date.now() > until) return false;
    await new Promise((r) => setTimeout(r, 20));
  }
  return true;
}

function tail(buf: string, chunk: string, max = 16_000): string {
  const next = buf + chunk;
  return next.length > max ? next.slice(next.length - max) : next;
}

export interface FirecrackerBackend extends VMBackend {
  /** Instances currently alive (for the kill switch and for tests). */
  active(): string[];
  /** Kill switch: SIGKILLs every live microVM; each run ends `cancelled` with reason `kill-switch`. */
  killAll(): number;
}

/** A backend that boots one fresh Firecracker microVM per job, or refuses with a reason. */
export function firecrackerBackend(options: FirecrackerOptions): FirecrackerBackend {
  const interpreters = options.interpreters ?? [];
  const commands = options.commands ?? {};
  const problems = Object.entries(commands).flatMap(([id, entry]) => validateVMCommand(id, entry, interpreters));
  if (problems.length > 0) throw new Error(`invalid vm command table: ${problems.join('; ')}`);
  const ceilings = options.ceilings ?? { memoryMb: 4096, cpus: 4 };
  const maxOutputBytes = options.maxOutputBytes ?? 1_000_000;
  const tmpfsMb = options.tmpfsMb ?? 64;
  const bootArgs = options.bootArgs ?? DEFAULT_BOOT_ARGS;
  const production = options.production ?? false;
  const cgroupProbe: CgroupProbe = options.cgroupParent ? probeCgroupParent(options.cgroupParent) : { ok: false, reason: 'no cgroup parent configured' };
  const kills = new Map<string, (reason: 'timeout' | 'cancelled' | 'kill-switch') => void>();
  const live = new Set<string>();

  return {
    name: 'firecracker',
    active: () => [...live],
    killAll(): number {
      const all = [...kills.values()];
      for (const kill of all) kill('kill-switch');
      return all.length;
    },
    async capability(): Promise<VMBackendCapability> {
      return firecrackerCapability(options);
    },
    async cancel(runId: string): Promise<void> {
      kills.get(runId)?.('cancelled');
    },
    async execute(request: VMRunRequest & { signal: AbortSignal }): Promise<VMExecutionResult> {
      const t0 = Date.now();
      const events: VMJobEvent[] = [{ at: new Date().toISOString(), state: 'queued' }];
      const mark = (state: VMJobEvent['state'], detail?: string): void => {
        events.push({ at: new Date().toISOString(), state, ...(detail ? { detail } : {}) });
      };
      const refuse = (detail: string, measuredDigest = ''): VMExecutionResult => {
        mark('refused', detail);
        return { ok: false, detail: `${detail}; not executed`, measuredDigest, durationMs: Date.now() - t0, lifecycle: events };
      };

      const capability = firecrackerCapability(options);
      if (!capability.available) return refuse(`firecracker backend refused: ${capability.reason ?? 'unavailable'}${capability.details ? ` (${capability.details})` : ''}`);
      const assets = options.assets!;
      const entry = commands[request.toolId];
      if (!entry) return refuse(`vm runner has no command for ${request.toolId}`);
      const iso = request.isolation;
      if (iso.secrets.length > 0) return refuse('vm runs receive no secrets (critical tier withholds them)');
      if (iso.network === 'host') return refuse('vm runs never use the host network');
      if (iso.network === 'egress-allowlist' && !options.egress?.enabled) return refuse('egress allowlist cannot be enforced: the vm runner egress proxy is disabled');
      if (iso.network === 'egress-allowlist' && production && options.egress?.allowNonPublic) return refuse('non-public egress destinations are never allowed in production');
      if (!Number.isInteger(iso.memoryMb) || iso.memoryMb < VM_MIN_MEMORY_MB) return refuse(`memoryMb ${iso.memoryMb} is below the vm minimum of ${VM_MIN_MEMORY_MB}`);
      if (iso.memoryMb > ceilings.memoryMb) return refuse(`memoryMb ${iso.memoryMb} above vm ceiling ${ceilings.memoryMb}`);
      if (!Number.isInteger(iso.cpus) || iso.cpus < 1) return refuse('cpus must be a positive integer');
      if (iso.cpus > ceilings.cpus) return refuse(`cpus ${iso.cpus} above vm ceiling ${ceilings.cpus}`);
      if (!Number.isInteger(iso.pids) || iso.pids < 1) return refuse('pids must be a positive integer');
      if (production && !jailBwrap(options)) return refuse('vm runs require the VMM jail in production');
      if (production && !cgroupProbe.ok) return refuse(`vm runs require a cgroup v2 delegation in production; ${cgroupProbe.reason}`);
      if (!Number.isFinite(request.timeoutMs) || request.timeoutMs < VM_MIN_TIMEOUT_MS) return refuse(`timeoutMs ${request.timeoutMs} is below the vm minimum of ${VM_MIN_TIMEOUT_MS} (boot is part of the budget)`);
      if (request.signal.aborted) return refuse('cancelled before start');

      // The verified bytes are the bytes the guest receives.
      let artifact: Buffer;
      try {
        artifact = readFileSync(realpathSync(entry.artifactPath));
      } catch {
        return refuse(`artifact for ${request.toolId} is unreadable`);
      }
      const measured = hex(createHash('sha256').update(artifact).digest('hex'));
      if (measured !== request.expectedDigest) return refuse(`artifact digest ${measured} is not the reviewed ${request.expectedDigest}`, measured);

      // Re-hash every pinned asset for this execution, not just at startup.
      for (const [name, path, pinned] of assetPins(options.image, assets)) {
        let digest: string;
        try {
          digest = await sha256FileAsync(path);
        } catch (error) {
          return refuse(`${name} unreadable: ${(error as Error).message}`, measured);
        }
        if (digest !== pinned) return refuse(`${name} digest ${digest} is not the pinned ${pinned}`, measured);
      }

      mark('provisioning');
      const instanceId = `fc-${request.runId.replace(/[^A-Za-z0-9._-]/g, '_').slice(0, 64)}-${randomUUID().slice(0, 12)}`;
      const workRoot = options.workRoot ?? join(tmpdir(), 'wasla-vm');
      mkdirSync(workRoot, { recursive: true, mode: 0o700 });
      const work = mkdtempSync(join(workRoot, 'vm-'));
      live.add(instanceId);
      let cgroup: RunCgroup | undefined;
      let proxy: EgressProxy | undefined;
      const cleanup = async (): Promise<{ usage?: CgroupUsage; egress: VMEgressDecision[]; workRemoved: boolean }> => {
        const egress = (proxy?.log ?? []).map((e) => ({ host: e.host, port: e.port, decision: e.decision, ...(e.reason ? { reason: e.reason } : {}) }));
        await proxy?.close().catch(() => undefined);
        const usage = cgroup ? await cgroup.finish() : undefined;
        rmSync(work, { recursive: true, force: true });
        live.delete(instanceId);
        return { usage, egress, workRemoved: !existsSync(work) };
      };

      const jobPath = join(work, 'job.img');
      const outPath = join(work, 'out.img');
      const configPath = join(work, 'vm.json');
      const vsockPath = join(work, 'v.sock');
      const egressOn = iso.network === 'egress-allowlist';
      const bwrap = jailBwrap(options);
      // Paths as the VMM sees them: inside the jail, or the host paths without one.
      const at = bwrap
        ? { ...JAIL, job: `${JAIL.work}/job.img`, out: `${JAIL.work}/out.img`, config: `${JAIL.work}/vm.json`, vsock: `${JAIL.work}/v.sock` }
        : { ...assets, work, job: jobPath, out: outPath, config: configPath, vsock: vsockPath };
      const toolMemoryMb = iso.memoryMb - VM_GUEST_RESERVE_MB;
      // The guest is x86_64 (guest/IMAGE.json); the tool user gets the same filter the bwrap sandbox loads (T-15).
      const toolFilter = seccompProfile('x64');
      if (!toolFilter) {
        await cleanup();
        return refuse('no seccomp profile for the guest tool user', measured);
      }
      try {
        const job: GuestJob = {
          v: 1,
          runId: request.runId,
          instanceId,
          capability: request.capability,
          artifact: { name: entry.artifactPath.split('/').pop() || 'tool', b64: artifact.toString('base64'), digest: request.expectedDigest },
          ...(entry.interpreter ? { interpreter: entry.interpreter } : {}),
          args: entry.args ?? [],
          input: request.input ?? null,
          timeoutMs: request.timeoutMs - VM_BOOT_RESERVE_MS,
          maxOutputBytes,
          tmpfsMb,
          pids: iso.pids,
          toolMemoryMb,
          workspace: iso.filesystem === 'workspace',
          ...(egressOn ? { egress: { listenPort: GUEST_RELAY_PORT, vsockPort: VSOCK_EGRESS_PORT } } : {}),
          toolSeccomp: { name: toolFilter.name, digest: toolFilter.digest, b64: toolFilter.program.toString('base64') },
        };
        writeJobDrive(jobPath, job);
        writeOutputDrive(outPath, maxOutputBytes);
        const limiter = options.io
          ? { rate_limiter: { bandwidth: { size: options.io.bandwidthBytes, refill_time: 1000 }, ops: { size: options.io.ops, refill_time: 1000 } } }
          : {};
        const config = {
          'boot-source': { kernel_image_path: at.kernel, boot_args: bootArgs },
          drives: [
            { drive_id: 'rootfs', path_on_host: at.rootfs, is_root_device: true, is_read_only: true, ...limiter },
            { drive_id: 'job', path_on_host: at.job, is_root_device: false, is_read_only: true, ...limiter },
            { drive_id: 'out', path_on_host: at.out, is_root_device: false, is_read_only: false, ...limiter },
          ],
          'machine-config': { vcpu_count: iso.cpus, mem_size_mib: iso.memoryMb, smt: false },
          ...(egressOn ? { vsock: { guest_cid: GUEST_CID, uds_path: at.vsock } } : {}),
        };
        writeFileSync(configPath, JSON.stringify(config), { mode: 0o600 });
        if (cgroupProbe.ok) {
          cgroup = createRunCgroup(options.cgroupParent!, request.runId, {
            memoryMb: iso.memoryMb + VMM_MEMORY_OVERHEAD_MB,
            pids: iso.cpus + 32,
            cpus: iso.cpus,
          });
        }
        if (egressOn) {
          proxy = await startEgressProxy({
            socketPath: `${vsockPath}_${VSOCK_EGRESS_PORT}`,
            allow: parseAllowlist(iso.networkAllowlist),
            allowNonPublic: options.egress?.allowNonPublic && !production,
          });
        }
      } catch (error) {
        await cleanup();
        mark('failed', `provisioning failed: ${(error as Error).message}`);
        return { ok: false, detail: `vm provisioning failed: ${(error as Error).message}`, measuredDigest: measured, durationMs: Date.now() - t0, lifecycle: events };
      }

      const vmmArgv = [at.firecracker, '--no-api', '--config-file', at.config, '--seccomp-filter', at.seccompFilter, '--id', instanceId, '--level', 'Warning'];
      const kvmPath = options.kvmPath ?? '/dev/kvm';
      const fcArgv = bwrap
        ? [
            bwrap, '--unshare-all', '--die-with-parent', '--new-session', '--cap-drop', 'ALL',
            '--dev', '/dev', '--dev-bind', kvmPath, '/dev/kvm',
            '--ro-bind', assets.firecracker, JAIL.firecracker, '--ro-bind', assets.seccompFilter, JAIL.seccompFilter,
            '--ro-bind', assets.kernel, JAIL.kernel, '--ro-bind', assets.rootfs, JAIL.rootfs,
            '--bind', work, JAIL.work, '--ro-bind', jobPath, at.job, '--ro-bind', configPath, at.config,
            '--chdir', JAIL.work, '--', ...vmmArgv,
          ]
        : vmmArgv;
      const argv = cgroup ? ['/bin/sh', '-c', 'echo $$ > "$1" || exit 125; shift; exec "$@"', 'wasla-cgroup', cgroup.procsFile, ...fcArgv] : fcArgv;
      const startedAt = new Date().toISOString();
      mark('running');
      const child = spawn(argv[0]!, argv.slice(1), { cwd: work, env: { PATH: '/usr/bin:/bin' }, stdio: ['ignore', 'pipe', 'pipe'], detached: true });
      let console = '';
      let stderr = '';
      child.stdout.setEncoding('utf8').on('data', (c: string) => (console = tail(console, c)));
      child.stderr.setEncoding('utf8').on('data', (c: string) => (stderr = tail(stderr, c, 8000)));

      let killedFor: 'timeout' | 'cancelled' | 'kill-switch' | '' = '';
      let vmmPid: number | undefined = bwrap ? undefined : child.pid;
      let jailNs: Record<(typeof NAMESPACES)[number], boolean> | null = null;
      const kill = (reason: 'timeout' | 'cancelled' | 'kill-switch'): void => {
        if (killedFor) return;
        killedFor = reason;
        try {
          if (child.pid) process.kill(-child.pid, 'SIGKILL');
        } catch {
          /* already gone */
        }
        try {
          if (vmmPid && vmmPid !== child.pid) process.kill(vmmPid, 'SIGKILL');
        } catch {
          /* already gone */
        }
        cgroup?.kill();
      };
      kills.set(request.runId, kill);
      const onAbort = (): void => kill('cancelled');
      request.signal.addEventListener('abort', onAbort, { once: true });
      const deadline = setTimeout(() => kill('timeout'), request.timeoutMs);
      let seccomp: { threads: number; filtered: number } | null = null;
      const sampler = setInterval(() => {
        if (!vmmPid && child.pid) vmmPid = findVmmPid(child.pid, at.firecracker);
        if (!vmmPid) return;
        if (bwrap && !jailNs) jailNs = namespacesOf(vmmPid);
        const s = seccompSample(vmmPid);
        if (s && s.threads > 0) seccomp = s;
      }, 50);

      const exit = await new Promise<{ code: number | null; signal: NodeJS.Signals | null }>((resolve) => {
        child.once('error', () => resolve({ code: null, signal: null }));
        child.once('close', (code, sig) => resolve({ code, signal: sig }));
      });
      clearTimeout(deadline);
      clearInterval(sampler);
      request.signal.removeEventListener('abort', onAbort);
      kills.delete(request.runId);
      const endedAt = new Date().toISOString();

      let guest: GuestResult | undefined;
      let parseError = '';
      if (!killedFor) {
        try {
          guest = readResultDrive(outPath);
        } catch (error) {
          parseError = (error as Error).message;
        }
      }
      // Make sure the VMM itself is dead (not only the launcher), then wait for it to be reaped.
      try {
        // Only if that pid is still our VMM (exec'd as the jailed binary with this instance id), never a reused pid.
        const cmd = vmmPid && vmmPid !== child.pid ? readFileSync(`/proc/${vmmPid}/cmdline`, 'utf8').split('\0') : [];
        if (cmd[0] === at.firecracker && cmd.includes(instanceId)) process.kill(vmmPid!, 'SIGKILL');
      } catch {
        /* already gone */
      }
      const pidGone = (await waitGone(child.pid)) && (await waitGone(vmmPid));
      const { usage, egress, workRemoved } = await cleanup();
      const cgroupRemoved = cgroup ? usage?.removed === true : true;
      const destroyed = pidGone && cgroupRemoved && workRemoved;
      const durationMs = Date.now() - t0;
      const vmFacts: Record<string, unknown> = {
        instanceId,
        vmm: { exitCode: exit.code, signal: exit.signal, seccompThreads: seccomp, stderrTail: stderr.slice(-2000) },
        jail: bwrap ? { kind: 'bwrap', observed: jailNs !== null, namespaces: jailNs } : { kind: 'none' },
        teardown: { processGone: pidGone, cgroupRemoved, workDirRemoved: workRemoved },
        ...(usage ? { cgroup: usage } : {}),
        ...(egressOn ? { egress } : {}),
        consoleTail: console.slice(-4000),
      };
      const fail = (state: 'failed' | 'timed-out' | 'cancelled', detail: string): VMExecutionResult => {
        mark(state, detail);
        return { ok: false, detail, measuredDigest: guest?.artifactDigest ?? '', durationMs, lifecycle: events, facts: { vm: vmFacts } };
      };

      const why = killedFor as string;
      if (why === 'timeout') return fail('timed-out', `vm killed by the host after ${request.timeoutMs}ms; instance destroyed: ${destroyed}`);
      if (why) return fail('cancelled', `vm ${why}; instance destroyed: ${destroyed}`);
      if (!destroyed) return fail('failed', `vm instance not fully destroyed (process gone: ${pidGone}, cgroup removed: ${cgroupRemoved}, work dir removed: ${workRemoved})${usage?.leak ? `: ${usage.leak}` : ''}`);
      if (bwrap) {
        const ns = jailNs as Record<(typeof NAMESPACES)[number], boolean> | null;
        const shared = ns ? NAMESPACES.filter((n) => !ns[n]) : [];
        if (!ns && guest) return fail('failed', 'vmm jail was not observed around the VMM process');
        if (shared.length > 0) return fail('failed', `vmm jail shared host namespaces: ${shared.join(', ')}`);
      }
      if (!guest) return fail('failed', `vm produced no result: ${parseError}; vmm exit ${exit.code ?? exit.signal}`);
      if (guest.runId !== request.runId || guest.instanceId !== instanceId) return fail('failed', 'guest result is not bound to this run and instance');
      if (guest.status === 'agent-error') return fail('failed', `guest agent error: ${guest.error ?? 'unknown'}`);
      if (guest.artifactDigest !== request.expectedDigest) return fail('failed', `guest measured artifact ${guest.artifactDigest ?? 'nothing'}, reviewed ${request.expectedDigest}`);
      if (guest.status === 'artifact-mismatch') return fail('failed', 'guest refused the artifact: digest mismatch');
      if (guest.status === 'spawn-failed') return fail('failed', `tool did not start in the guest: ${guest.detail ?? ''}`);
      // T-15: the tool ran under the filter the host sent, observed on the tool process itself.
      const sc = guest.toolSeccomp;
      if (!sc) return fail('failed', 'guest reported no tool seccomp filter; the tool was not filtered');
      vmFacts.toolSeccomp = sc;
      if (sc.digest !== toolFilter.digest) return fail('failed', `guest tool seccomp filter ${sc.digest} is not the requested ${toolFilter.digest}`);
      if (sc.mode !== 2 || sc.noNewPrivs !== 1 || !(sc.filters !== null && sc.filters >= 1)) {
        return fail('failed', `tool process was not observed under a seccomp filter (Seccomp ${sc.mode}, NoNewPrivs ${sc.noNewPrivs}, filters ${sc.filters})`);
      }
      if (guest.artifactDigestAfter !== request.expectedDigest) return fail('failed', 'artifact changed inside the guest during the run');
      const g = guest.guest;
      if (!g) return fail('failed', 'guest result has no guest facts');
      if (!g.rootReadOnly) return fail('failed', 'guest root filesystem was not read-only');
      const nics = g.interfaces.filter((name) => name !== 'lo');
      if (nics.length > 0) return fail('failed', `guest had network interfaces ${nics.join(', ')}; vm runs get none`);
      const limits = guest.limits;
      if (!limits) return fail('failed', 'guest reported no tool cgroup limits; the tool was not confined');
      if (limits.memoryMaxBytes !== toolMemoryMb * 1024 * 1024 || limits.pidsMax !== iso.pids) {
        return fail('failed', `guest tool limits differ from the request (memory.max ${limits.memoryMaxBytes}, want ${toolMemoryMb * 1024 * 1024}; pids.max ${limits.pidsMax}, want ${iso.pids})`);
      }
      vmFacts.toolLimits = limits;
      if (limits.oomKills > 0) {
        return fail('failed', `tool stopped by the guest memory limit: oom-kill at memory.max ${toolMemoryMb} MiB (guest ${iso.memoryMb} MiB); exit ${guest.exitCode ?? `signal ${guest.signal}`}`);
      }
      if (guest.status === 'timeout') return fail('timed-out', `tool exceeded ${request.timeoutMs - VM_BOOT_RESERVE_MS}ms inside the guest`);
      if (guest.status === 'output-limit') return fail('failed', `stdout exceeded ${maxOutputBytes} bytes`);
      if (guest.exitCode !== 0) return fail('failed', `exit ${guest.exitCode ?? `signal ${guest.signal}`}: ${(guest.stderrTail ?? '').trim().slice(0, 300) || 'no stderr'}`);

      let output: unknown;
      const text = (guest.stdout ?? Buffer.alloc(0)).toString('utf8');
      try {
        output = text.trim() ? JSON.parse(text) : null;
      } catch {
        return fail('failed', 'stdout is not JSON');
      }

      const filtered = seccomp as { threads: number; filtered: number } | null;
      const seccompHeld = filtered !== null && filtered.threads > 0 && filtered.filtered === filtered.threads;
      const attestation: VMAttestation = {
        level: 'vm',
        backend: 'firecracker',
        instanceId,
        ephemeral: true,
        destroyed: true,
        kvm: true,
        guest: options.image,
        artifactDigest: guest.artifactDigest!,
        seccomp: seccompHeld ? options.image.vmmSeccompDigest : null,
        cgroup: Boolean(cgroup) && usage !== undefined,
        network: egressOn ? 'egress-proxy' : 'none',
        ...(egressOn
          ? { egress: { mode: 'allowlist' as const, allowlist: [...iso.networkAllowlist], decisions: egress } }
          : { egress: { mode: 'none' as const, allowlist: [], decisions: [] } }),
        kernel: {
          guestRelease: g.kernelRelease,
          guestVersion: g.kernelVersion ?? '',
          guestBootId: g.bootId ?? '',
          hostRelease: release(),
          hostBootId: hostBootId(),
        },
        resources: { vcpus: iso.cpus, memoryMib: iso.memoryMb, guestCpus: g.cpus ?? 0, guestMemTotalKb: g.memTotalKb ?? 0 },
        startedAt,
        endedAt,
      };
      mark('succeeded');
      return {
        ok: true,
        output,
        detail: 'completed in a fresh microVM; instance destroyed',
        measuredDigest: guest.artifactDigest!,
        durationMs,
        attestation,
        lifecycle: events,
        facts: { vm: { ...vmFacts, guest: g, toolUid: guest.toolUid, guestDurationMs: guest.durationMs, agentMs: guest.agentMs } },
      };
    },
  };
}
