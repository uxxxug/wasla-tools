/**
 * Real-isolation tests: every test here boots real Firecracker microVMs on
 * KVM from the pinned guest image built by `guest/build.sh`. Nothing is
 * mocked; the assertions are made on what the guest kernel reports and on
 * what the host can observe afterwards.
 *
 * Needs: /dev/kvm (read/write), RUNNER_GUEST_DIR (guest/build.sh output),
 * RUNNER_VM_CGROUP_PARENT (delegated cgroup v2 directory).
 *
 * Without them the suite is skipped in ordinary runs, and FAILS when
 * WASLA_REQUIRE_KVM=1 (the CI "vm isolation" job), so the job meant to prove
 * isolation can never pass by skipping.
 */
import { execFileSync } from 'node:child_process';
import { createHash, randomUUID } from 'node:crypto';
import { chmodSync, copyFileSync, existsSync, mkdtempSync, readFileSync, readdirSync, symlinkSync, writeFileSync } from 'node:fs';
import { createServer, type AddressInfo } from 'node:net';
import { release, tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import type { IsolationProfile } from '../src/contracts.js';
import type { ExecutorResult } from '../src/orchestrator.js';
import { runnerClient } from '../src/runner/client.js';
import { createTieredExecutor } from '../src/runner/tiered.js';
import { createVMExecutor } from '../src/runner/vm/backend.js';
import type { GuestImage } from '../src/runner/vm/contracts.js';
import {
  type FirecrackerAssets,
  type FirecrackerOptions,
  type VMCommand,
  firecrackerBackend,
  firecrackerCapability,
} from '../src/runner/vm/firecracker.js';
import { vmRunnerFromEnv } from '../src/runner/vm/main.js';

const REQUIRE = process.env.WASLA_REQUIRE_KVM === '1';
const GUEST_DIR = process.env.RUNNER_GUEST_DIR ? resolve(process.env.RUNNER_GUEST_DIR) : '';
const CGROUP_PARENT = process.env.RUNNER_VM_CGROUP_PARENT ?? '';
const KVM = process.env.RUNNER_KVM_PATH ?? '/dev/kvm';
const FIXTURES = resolve('tests/fixtures/vm');

const described = GUEST_DIR && existsSync(join(GUEST_DIR, 'image.json'))
  ? (JSON.parse(readFileSync(join(GUEST_DIR, 'image.json'), 'utf8')) as { image: GuestImage; bootArgs: string; interpreters: string[]; kernelRelease?: string })
  : undefined;
const assets: FirecrackerAssets | undefined = GUEST_DIR
  ? { firecracker: join(GUEST_DIR, 'firecracker'), seccompFilter: join(GUEST_DIR, 'seccomp.bpf'), kernel: join(GUEST_DIR, 'vmlinux'), rootfs: join(GUEST_DIR, 'rootfs.squashfs') }
  : undefined;
const ready = Boolean(described && assets && CGROUP_PARENT && firecrackerCapability({ image: described.image, assets, kvmPath: KVM }).available);

const digestOf = (path: string): string => `sha256:${createHash('sha256').update(readFileSync(path)).digest('hex')}`;
const hostBootId = (): string => readFileSync('/proc/sys/kernel/random/boot_id', 'utf8').trim();

const TOOLS = ['facts', 'sleep', 'mem', 'forks', 'egress'] as const;
type Tool = (typeof TOOLS)[number];
const commands: Record<string, VMCommand> = Object.fromEntries(
  TOOLS.map((t) => [`wasla-test/${t}`, { artifactPath: join(FIXTURES, `${t}.py`), interpreter: '/usr/bin/python3' }]),
);

function profile(overrides: Partial<IsolationProfile> = {}): IsolationProfile {
  return {
    risk: 'critical', memoryMb: 256, cpus: 1, pids: 64, network: 'none', networkAllowlist: [], filesystem: 'read-only',
    secrets: [], requiresHumanApproval: true, internalOnly: false, reasons: ['kvm test'], ...overrides,
  };
}

function backendWith(extra: Partial<FirecrackerOptions> = {}) {
  return firecrackerBackend({
    image: described!.image,
    assets: assets!,
    kvmPath: KVM,
    bootArgs: described!.bootArgs,
    interpreters: described!.interpreters,
    commands,
    cgroupParent: CGROUP_PARENT,
    ...extra,
  });
}

function call(tool: Tool, input: unknown, options: { isolation?: IsolationProfile; timeoutMs?: number; signal?: AbortSignal; digest?: string } = {}) {
  return {
    runId: `kvm-${tool}-${randomUUID().slice(0, 8)}`,
    tool: { manifest: { id: `wasla-test/${tool}`, source: { digest: options.digest ?? digestOf(join(FIXTURES, `${tool}.py`)) } }, state: 'available', evidenceIds: [], history: [] } as never,
    isolation: options.isolation ?? profile(),
    capability: 'test',
    input,
    timeoutMs: options.timeoutMs ?? 60_000,
    signal: options.signal ?? new AbortController().signal,
  };
}

type VMFacts = {
  instanceId: string;
  kernel: { guestRelease: string; guestBootId: string; hostRelease: string; hostBootId: string };
  resources: { vcpus: number; memoryMib: number; guestCpus: number; guestMemTotalKb: number };
  destroyed?: boolean;
  teardown: { processGone: boolean; cgroupRemoved: boolean; workDirRemoved: boolean };
  cgroup: { limits: { memoryMaxBytes: number; pidsMax: number; cpuMax: string }; removed: boolean; memoryPeakBytes: number | null };
  vmm: { seccompThreads: { threads: number; filtered: number } | null };
  egress?: { decisions: Array<{ host: string; port: number; decision: string }> };
};
const vmOf = (r: ExecutorResult): VMFacts => (r.facts as { vm: VMFacts }).vm;

const noFirecrackerFor = (instanceId: string): boolean => {
  try {
    const out = execFileSync('pgrep', ['-af', instanceId], { encoding: 'utf8' });
    return !out.split('\n').some((line) => line.includes('firecracker') && line.includes('--id'));
  } catch {
    return true; // pgrep exits 1 when nothing matches
  }
};

describe('kvm prerequisites', () => {
  it.runIf(REQUIRE)('has KVM, pinned guest assets and a cgroup delegation (WASLA_REQUIRE_KVM=1)', () => {
    expect(GUEST_DIR, 'RUNNER_GUEST_DIR').not.toBe('');
    expect(described, 'image.json').toBeDefined();
    expect(CGROUP_PARENT, 'RUNNER_VM_CGROUP_PARENT').not.toBe('');
    expect(firecrackerCapability({ image: described!.image, assets: assets!, kvmPath: KVM })).toMatchObject({ available: true, kvm: true });
  });
});

describe.skipIf(!ready)('firecracker microVM isolation (real KVM)', { timeout: 90_000 }, () => {
  const executor = () => createVMExecutor({ backend: backendWith(), image: described!.image });

  it('runs a critical tool in a guest with its own kernel, and the attestation verifies', async () => {
    const marker = join(mkdtempSync(join(tmpdir(), 'wasla-host-')), `marker-${randomUUID()}`);
    writeFileSync(marker, 'host-only');
    const r = await executor().execute(call('facts', { marker, hostBootId: hostBootId(), echo: 'مرحبا' }));
    expect(r.detail).toBe('completed in a fresh microVM; instance destroyed');
    expect(r.ok).toBe(true);
    expect(r.enforcement).toEqual({ runner: 'firecracker', level: 'vm', seccomp: described!.image.vmmSeccompDigest, cgroup: true, network: 'none' });
    const out = r.output as Record<string, unknown>;
    const vm = vmOf(r);
    // Distinct kernel: different release and boot id from the host, and the
    // attestation's guest boot id is the one the tool itself read.
    expect(out.release).not.toBe(release());
    expect(out.release).toBe(vm.kernel.guestRelease);
    if (described!.kernelRelease) expect(out.release).toBe(described!.kernelRelease);
    expect(out.bootId).toBe(vm.kernel.guestBootId);
    expect(out.bootId).not.toBe(hostBootId());
    expect(vm.kernel.hostBootId).toBe(hostBootId());
    expect(out.hostBootIdSeen).toBe(false);
    // Host filesystem and processes are invisible.
    expect(out.markerVisible).toBe(false);
    const processes = out.processes as string[];
    expect(processes.some((p) => /node|vitest|firecracker/.test(p))).toBe(false);
    expect(processes.length).toBeLessThan(20);
    // No network devices, read-only root, unprivileged tool user.
    expect(out.interfaces).toEqual(['lo']);
    expect(out.rootWritable).toBe(false);
    expect(out.etcWritable).toBe(false);
    expect(out.uid).toBe(65534);
    expect(out.input).toBe('مرحبا');
    // Resources: what was configured, read back by host cgroup and seen by the guest.
    expect(vm.resources).toMatchObject({ vcpus: 1, memoryMib: 256, guestCpus: 1 });
    expect(vm.resources.guestMemTotalKb).toBeLessThanOrEqual(256 * 1024);
    expect(vm.cgroup.limits).toMatchObject({ memoryMaxBytes: (256 + 256) * 1024 * 1024, pidsMax: 33, cpuMax: '100000 100000' });
    // VMM seccomp on every thread, instance destroyed.
    expect(vm.vmm.seccompThreads!.threads).toBeGreaterThan(0);
    expect(vm.vmm.seccompThreads!.filtered).toBe(vm.vmm.seccompThreads!.threads);
    expect(vm.teardown).toEqual({ processGone: true, cgroupRemoved: true, workDirRemoved: true });
    expect(vm.destroyed).toBe(true);
    // No per-run cgroup leaf survives (tests in this file run sequentially).
    expect(readdirSync(CGROUP_PARENT).filter((d) => d.startsWith('run-'))).toEqual([]);
    expect(noFirecrackerFor(vm.instanceId)).toBe(true);
  });

  it('boots a fresh VM per execution: new instance, new kernel boot, nothing persists', async () => {
    const backend = backendWith();
    const ex = createVMExecutor({ backend, image: described!.image });
    const a = await ex.execute(call('facts', {}));
    const b = await ex.execute(call('facts', {}));
    expect(a.ok && b.ok).toBe(true);
    expect(vmOf(a).instanceId).not.toBe(vmOf(b).instanceId);
    expect((a.output as { bootId: string }).bootId).not.toBe((b.output as { bootId: string }).bootId);
    expect((a.output as { tmpPersisted: boolean }).tmpPersisted).toBe(false);
    expect((b.output as { tmpPersisted: boolean }).tmpPersisted).toBe(false);
    expect(backend.active()).toEqual([]);
  });

  it('gives the guest exactly the vCPUs and memory of the profile', async () => {
    const r = await executor().execute(call('facts', {}, { isolation: profile({ cpus: 2, memoryMb: 512 }) }));
    expect(r.ok).toBe(true);
    expect((r.output as { cpus: number }).cpus).toBe(2);
    expect(vmOf(r).resources).toMatchObject({ vcpus: 2, memoryMib: 512, guestCpus: 2 });
    expect(vmOf(r).resources.guestMemTotalKb).toBeGreaterThan(256 * 1024);
    expect(vmOf(r).resources.guestMemTotalKb).toBeLessThanOrEqual(512 * 1024);
  });

  it('confines memory to the VM: the guest kernel stops a tool that exceeds it', async () => {
    const small = await executor().execute(call('mem', { mib: 32 }));
    expect(small.ok).toBe(true);
    const big = await executor().execute(call('mem', { mib: 400 }));
    expect(big.ok).toBe(false);
    expect(big.detail).toMatch(/^exit |signal|no result|agent error/);
    expect(vmOf(big).teardown).toEqual({ processGone: true, cgroupRemoved: true, workDirRemoved: true });
  });

  it('caps processes inside the guest', async () => {
    const r = await executor().execute(call('forks', { n: 200 }, { isolation: profile({ pids: 16 }) }));
    expect(r.ok).toBe(true);
    const out = r.output as { made: number; refused: number };
    expect(out.refused).toBe(1);
    expect(out.made).toBeLessThan(16);
  });

  it('times out a tool inside the guest and destroys the VM', async () => {
    const t0 = Date.now();
    const r = await executor().execute(call('sleep', {}, { timeoutMs: 6_000 }));
    expect(r.ok).toBe(false);
    expect(r.detail).toMatch(/tool exceeded 3000ms inside the guest|vm killed by the host after 6000ms|timed out/);
    expect(Date.now() - t0).toBeLessThan(15_000);
  });

  it('cancels a running VM on abort and leaves nothing behind', async () => {
    const backend = backendWith();
    const ac = new AbortController();
    const started = backend.execute({
      runId: `kvm-cancel-${randomUUID().slice(0, 8)}`, toolId: 'wasla-test/sleep', capability: 'test', input: {},
      isolation: profile(), expectedDigest: digestOf(join(FIXTURES, 'sleep.py')), timeoutMs: 60_000, image: described!.image, signal: ac.signal,
    });
    setTimeout(() => ac.abort(), 2_500);
    const r = await started;
    expect(r.ok).toBe(false);
    expect(r.detail).toMatch(/^vm cancelled; instance destroyed: true$/);
    expect(backend.active()).toEqual([]);
    const vm = (r.facts as { vm: VMFacts }).vm;
    expect(vm.teardown).toEqual({ processGone: true, cgroupRemoved: true, workDirRemoved: true });
    expect(noFirecrackerFor(vm.instanceId)).toBe(true);
  });

  it('kill switch: killAll destroys every live VM', async () => {
    const backend = backendWith();
    const run = (id: string) => backend.execute({
      runId: `kvm-kill-${id}`, toolId: 'wasla-test/sleep', capability: 'test', input: {}, isolation: profile(),
      expectedDigest: digestOf(join(FIXTURES, 'sleep.py')), timeoutMs: 60_000, image: described!.image, signal: new AbortController().signal,
    });
    const runs = [run('a'), run('b')];
    await new Promise((r) => setTimeout(r, 2_500));
    expect(backend.active().length).toBe(2);
    expect(backend.killAll()).toBe(2);
    const results = await Promise.all(runs);
    for (const r of results) {
      expect(r.ok).toBe(false);
      expect(r.detail).toBe('vm kill-switch; instance destroyed: true');
    }
    expect(backend.active()).toEqual([]);
  });

  it('refuses a tampered kernel or rootfs and an artifact that is not the reviewed one', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'wasla-tamper-'));
    for (const f of readdirSync(GUEST_DIR)) if (f !== 'vmlinux') symlinkSync(join(GUEST_DIR, f), join(dir, f));
    copyFileSync(join(GUEST_DIR, 'vmlinux'), join(dir, 'vmlinux'));
    chmodSync(join(dir, 'vmlinux'), 0o644);
    const bytes = readFileSync(join(dir, 'vmlinux'));
    bytes[bytes.length - 1] = (bytes[bytes.length - 1] ?? 0) ^ 0xff;
    writeFileSync(join(dir, 'vmlinux'), bytes);
    const tampered = { ...assets!, kernel: join(dir, 'vmlinux') };
    expect(firecrackerCapability({ image: described!.image, assets: tampered, kvmPath: KVM })).toMatchObject({ available: false, reason: 'asset-digest-mismatch' });
    const r = await createVMExecutor({ backend: backendWith({ assets: tampered }), image: described!.image }).execute(call('facts', {}));
    expect(r.ok).toBe(false);
    expect(r.detail).toMatch(/vm backend unavailable: asset-digest-mismatch/);

    const otherRootfs = { ...described!.image, rootfsDigest: `sha256:${'0'.repeat(64)}` };
    expect(firecrackerCapability({ image: otherRootfs, assets: assets!, kvmPath: KVM })).toMatchObject({ available: false, reason: 'asset-digest-mismatch' });

    const wrong = await executor().execute(call('facts', {}, { digest: `sha256:${'a'.repeat(64)}` }));
    expect(wrong.ok).toBe(false);
    expect(wrong.detail).toMatch(/is not the reviewed sha256:a{64}/);
  });

  describe('egress through the host allowlist proxy (vsock)', () => {
    let server: ReturnType<typeof createServer>;
    let port = 0;
    beforeAll(async () => {
      server = createServer((s) => s.end('WASLA-HELLO\n'));
      // Dual-stack so `localhost` works whichever loopback address resolves first.
      await new Promise<void>((r, j) => {
        server.once('error', j);
        server.listen({ port: 0, host: '::', ipv6Only: false }, () => r());
      }).catch(() => new Promise<void>((r) => server.listen(0, '127.0.0.1', () => r())));
      port = (server.address() as AddressInfo).port;
    });
    afterAll(() => new Promise<void>((r) => server.close(() => r())));
    // allowNonPublic lets the test reach its own loopback server; production refuses it.
    const egress = () => createVMExecutor({ backend: backendWith({ egress: { enabled: true, allowNonPublic: true } }), image: described!.image });
    const lookupLocal = profile({ network: 'egress-allowlist', networkAllowlist: [] });

    it('tunnels to an allowlisted destination and to nothing else', async () => {
      const isolation = { ...lookupLocal, networkAllowlist: [`localhost:${port}`] };
      const r = await egress().execute(call('egress', { target: `localhost:${port}` }, { isolation }));
      expect(r.detail).toBe('completed in a fresh microVM; instance destroyed');
      const out = r.output as { status: string; banner: string; direct: string };
      expect(out.status).toBe('200');
      expect(out.banner).toBe('WASLA-HELLO\n');
      expect(out.direct).not.toBe('connected');
      expect(r.enforcement?.network).toBe('egress-proxy');
      expect(vmOf(r).egress?.decisions).toEqual([expect.objectContaining({ host: 'localhost', port, decision: 'allowed' })]);
    });

    it('denies a destination that is not allowlisted, and the run is not verified', async () => {
      const isolation = { ...lookupLocal, networkAllowlist: [`localhost:${port}`] };
      const r = await egress().execute(call('egress', { target: `not-allowed.example:${port}` }, { isolation }));
      expect(r.ok).toBe(false);
      expect(r.detail).toMatch(/attested egress to not-allowed\.example:\d+ was denied but the run continued/);
    });
  });

  it('end to end: tier router -> runner HTTP client -> VM runner process surface -> microVM', async () => {
    const commandsFile = join(mkdtempSync(join(tmpdir(), 'wasla-cmds-')), 'commands.json');
    writeFileSync(commandsFile, JSON.stringify(commands));
    const token = randomUUID() + randomUUID();
    const { server } = vmRunnerFromEnv({
      RUNNER_TOKEN: token,
      RUNNER_GUEST_DIR: GUEST_DIR,
      RUNNER_GUEST_IMAGE_REF: described!.image.imageRef,
      RUNNER_GUEST_KERNEL_DIGEST: described!.image.kernelDigest,
      RUNNER_GUEST_ROOTFS_DIGEST: described!.image.rootfsDigest,
      RUNNER_GUEST_VMM_DIGEST: described!.image.vmmDigest,
      RUNNER_GUEST_SECCOMP_DIGEST: described!.image.vmmSeccompDigest,
      RUNNER_VM_COMMANDS_FILE: commandsFile,
      RUNNER_VM_CGROUP_PARENT: CGROUP_PARENT,
      RUNNER_KVM_PATH: KVM,
      RUNNER_PRODUCTION: '1',
    });
    await new Promise<void>((r) => server.listen(0, '127.0.0.1', () => r()));
    try {
      const url = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
      const sandbox = { execute: async () => ({ ok: false, detail: 'sandbox must not be used for critical tools', measuredDigest: '', durationMs: 0 }) };
      const tiered = createTieredExecutor({ sandbox, vm: runnerClient({ url, token }), production: true });
      const r = await tiered.execute(call('facts', { echo: 'e2e' }));
      expect(r.detail).toBe('completed in a fresh microVM; instance destroyed');
      expect(r.ok).toBe(true);
      expect(r.enforcement?.level).toBe('vm');
      expect((r.output as { input: string }).input).toBe('e2e');
      expect((r.output as { bootId: string }).bootId).not.toBe(hostBootId());

      const denied = await runnerClient({ url, token: 'wrong-token-wrong-token' }).execute(call('facts', {}));
      expect(denied.ok).toBe(false);
    } finally {
      await new Promise<void>((r) => server.close(() => r()));
    }
  });
});
