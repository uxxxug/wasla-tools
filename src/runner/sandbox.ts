/**
 * Sandboxed execution runner (bubblewrap).
 *
 * `createLocalRunner` proves the execution protocol but shares the host
 * kernel namespaces and filesystem. This runner keeps the same `Executor`
 * contract and the same artifact binding (the verified bytes are snapshotted
 * and only the snapshot runs), and additionally ENFORCES the isolation
 * profile derived by `policy.ts`, or refuses to run:
 *
 * | Profile field | Enforcement |
 * | --- | --- |
 * | `network: 'none'` | new network namespace (`--unshare-all`): no interfaces but loopback |
 * | `network: 'egress-allowlist'` | same empty namespace; the only way out is the runner's CONNECT proxy on a bound Unix socket, enforcing the allowlist (`egress.ts`); refused when the proxy is not enabled |
 * | `network: 'host'` | refused unless `allowHostNetwork` is set by the operator |
 * | `filesystem: 'read-only'` | host `/usr` read-only, artifact read-only at `/tool`, private size-capped `/tmp` |
 * | `filesystem: 'workspace'` | as above plus a private size-capped writable `/workspace` (cwd) |
 * | `memoryMb` | cgroup v2 `memory.max` + `memory.swap.max=0` for the whole run (`cgroup.ts`); without a cgroup only `RLIMIT_DATA` = `memoryMb` + the interpreter's measured reservation (`rlimit.ts`), a per-process approximation |
 * | disk I/O | cgroup v2 `io.max` (rbps/wbps/riops/wiops) on the disks behind the run's read paths when `io` is delegated; degraded (attested `io: false`) otherwise |
 * | `pids` | new PID namespace + `RLIMIT_NPROC` inside the new user namespace + cgroup `pids.max` |
 * | `cpus` | CPU affinity (`taskset`) to that many cores + cgroup `cpu.max` quota |
 * | syscalls | custom seccomp deny-list with a closed tail (`seccomp.ts`) loaded by `bwrap --seccomp`; no profile for the host arch is a refusal |
 * | `secrets` | only the named secrets are injected; a named secret that is not provisioned is a refusal |
 *
 * The tier a profile carries decides what is mandatory (`tiers.ts`): a run
 * whose tier needs cgroup limits is refused when the cgroup parent is not
 * usable, and `production: true` makes cgroups, the egress proxy's public-
 * address rule and the absence of host network mandatory for every tier.
 * What it does NOT provide is a separate kernel: tools rated `critical` need a
 * VM/microVM runner (docs/INFRA_REQUIREMENTS.md) and are always refused here.
 */

import { chmodSync, existsSync, lstatSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { availableParallelism, tmpdir } from 'node:os';
import { basename, isAbsolute, join } from 'node:path';
import type { Executor, RunnerCapabilities } from '../orchestrator.js';
import { blockDevicesFor, createRunCgroup, DEFAULT_IO_LIMITS, probeCgroupParent, type CgroupProbe, type IoLimits, type RunCgroup } from './cgroup.js';
import { MIB, measureBaselines } from './rlimit.js';
import { parseAllowlist, RELAY_PORT, RELAY_SOURCE, startEgressProxy, type EgressProxy, type EgressRule } from './egress.js';
import { createLocalRunner, type Launch, type Launcher, type LocalRunnerOptions } from './local.js';
import { seccompProfile } from './seccomp.js';
import { requirementFor, type Enforcement } from './tiers.js';

export interface SandboxRunnerOptions extends Omit<LocalRunnerOptions, 'launcher'> {
  /** Absolute path to bwrap. Default `/usr/bin/bwrap`. */
  bwrapPath?: string;
  /** Absolute path to prlimit. Default `/usr/bin/prlimit`. */
  prlimitPath?: string;
  /** Absolute path to taskset. Default `/usr/bin/taskset`. */
  tasksetPath?: string;
  /** Secret values by logical name; only names in the profile are injected. */
  secrets?: Record<string, string>;
  /** Allow `network: 'host'` profiles. Default false. */
  allowHostNetwork?: boolean;
  /** Refuse `critical` tools (they need a VM boundary). Default true. */
  requireVmForCritical?: boolean;
  /** Size cap for the private /tmp and /workspace tmpfs, in MB. Default 64. */
  tmpfsMb?: number;
  /**
   * Runner-side ceilings. The profile arrives from the (authenticated)
   * control plane, but the runner does not trust it beyond these bounds:
   * a request above a ceiling is refused, not clamped. Defaults match the
   * `critical` ceiling in policy.ts.
   */
  ceilings?: { memoryMb: number; cpus: number; pids: number };
  /**
   * Delegated cgroup v2 directory under which each run gets a leaf cgroup.
   * Probed once at construction; tiers that require cgroups are refused when
   * the probe failed.
   */
  cgroupParent?: string;
  /** Production posture: cgroups mandatory for every tier, no host network, public-only egress. */
  production?: boolean;
  /** Enforced egress allowlist via the runner's CONNECT proxy. Disabled by default (egress profiles are then refused). */
  egress?: {
    enabled: boolean;
    /** Tests only: allow loopback/private destinations. Refused in production. */
    allowNonPublic?: boolean;
    lookup?: (host: string) => Promise<string[]>;
    maxConnections?: number;
    maxBytesPerTunnel?: number;
  };
  /**
   * cgroup `io.max` limits per run (bytes/s and IO/s on each backing disk).
   * Applied whenever the io controller is delegated; `required` refuses runs
   * when it is not (env `RUNNER_REQUIRE_IO_LIMITS=1`).
   */
  io?: { rbpsBytes?: number; wbpsBytes?: number; riops?: number; wiops?: number; required?: boolean };
  /**
   * Internal: per-interpreter RLIMIT_DATA baseline in MiB, used only without
   * a cgroup (see rlimit.ts). Measured by createSandboxRunner, asynchronously:
   * a run that needs it waits for it, and a failed measurement refuses the run.
   */
  dataBaselineMb?: Map<string, number> | Promise<Map<string, number>>;
  /** Internal: result of probing `cgroupParent` (set by createSandboxRunner). */
  cgroupProbe?: CgroupProbe;
}

/** True when the sandbox prerequisites exist on this host. */
export function sandboxAvailable(options: Pick<SandboxRunnerOptions, 'bwrapPath' | 'prlimitPath' | 'tasksetPath'> = {}): boolean {
  return [options.bwrapPath ?? '/usr/bin/bwrap', options.prlimitPath ?? '/usr/bin/prlimit', options.tasksetPath ?? '/usr/bin/taskset'].every(
    (p) => existsSync(p),
  );
}

function rootMounts(): string[] {
  const args: string[] = ['--ro-bind', '/usr', '/usr'];
  for (const dir of ['/bin', '/sbin', '/lib', '/lib64', '/lib32']) {
    if (!existsSync(dir)) continue;
    const st = lstatSync(dir);
    if (st.isSymbolicLink()) {
      // merged-/usr hosts: /lib -> usr/lib
      const target = realpathSync(dir);
      args.push('--symlink', target.replace(/^\//, ''), dir);
    } else {
      args.push('--ro-bind', dir, dir);
    }
  }
  if (existsSync('/etc/ld.so.cache')) args.push('--ro-bind', '/etc/ld.so.cache', '/etc/ld.so.cache');
  return args;
}

export function bwrapLauncher(options: SandboxRunnerOptions): Launcher {
  const bwrap = options.bwrapPath ?? '/usr/bin/bwrap';
  const prlimit = options.prlimitPath ?? '/usr/bin/prlimit';
  const taskset = options.tasksetPath ?? '/usr/bin/taskset';
  const tmpfsBytes = String((options.tmpfsMb ?? 64) * 1024 * 1024);
  const requireVm = options.requireVmForCritical ?? true;

  const ceilings = options.ceilings ?? { memoryMb: 4096, cpus: 4, pids: 512 };

  const production = options.production ?? false;
  const seccomp = seccompProfile();
  const cgroupProbe: CgroupProbe = options.cgroupProbe ?? (options.cgroupParent ? probeCgroupParent(options.cgroupParent) : { ok: false, reason: 'no cgroup parent configured' });
  const ioRequired = options.io?.required ?? false;
  const ioLimits = { ...DEFAULT_IO_LIMITS, ...Object.fromEntries(Object.entries(options.io ?? {}).filter(([k, v]) => k !== 'required' && v !== undefined)) } as Omit<IoLimits, 'devices'>;
  for (const [k, v] of Object.entries(ioLimits)) {
    if (!Number.isInteger(v) || v <= 0) throw new Error(`io.${k} must be a positive integer`);
  }

  return async ({ runId, argv, snapshot, snapshotDir, isolation, env }) => {
    if (!isolation || typeof isolation !== 'object') return { refuse: 'no isolation profile' };
    if (!['none', 'egress-allowlist', 'host'].includes(isolation.network)) return { refuse: `unknown network mode ${String(isolation.network)}` };
    if (!['read-only', 'workspace'].includes(isolation.filesystem)) return { refuse: `unknown filesystem mode ${String(isolation.filesystem)}` };
    if (!Array.isArray(isolation.secrets) || isolation.secrets.some((n) => typeof n !== 'string')) return { refuse: 'secrets must be a list of names' };
    if (isolation.memoryMb > ceilings.memoryMb) return { refuse: `memoryMb ${isolation.memoryMb} above runner ceiling ${ceilings.memoryMb}` };
    if (isolation.cpus > ceilings.cpus) return { refuse: `cpus ${isolation.cpus} above runner ceiling ${ceilings.cpus}` };
    if (isolation.pids > ceilings.pids) return { refuse: `pids ${isolation.pids} above runner ceiling ${ceilings.pids}` };
    if (requireVm && isolation.risk === 'critical') {
      return { refuse: 'critical-risk tools require a VM runner' };
    }
    if (isolation.network === 'egress-allowlist' && !options.egress?.enabled) {
      return { refuse: 'egress allowlist cannot be enforced by the bubblewrap runner without the egress proxy' };
    }
    if (isolation.network === 'host' && (!options.allowHostNetwork || production)) {
      return { refuse: 'host network not allowed by this runner' };
    }
    if (isolation.network === 'host' && !requirementFor(isolation.risk).hostNetwork && isolation.risk !== 'low') {
      return { refuse: `host network is never permitted for ${isolation.risk}-risk tools` };
    }
    if (!seccomp) return { refuse: `no seccomp profile for architecture ${process.arch}` };
    const required = requirementFor(isolation.risk, { production });
    if (required.level === 'vm') return { refuse: 'critical-risk tools require a VM runner' };
    if (required.cgroup && !cgroupProbe.ok) {
      return { refuse: `${isolation.risk}-risk tools require cgroup v2 resource limits${production ? ' in production' : ''}; ${cgroupProbe.reason}` };
    }
    let rules: EgressRule[] = [];
    if (isolation.network === 'egress-allowlist') {
      if (production && options.egress?.allowNonPublic) return { refuse: 'non-public egress destinations are never allowed in production' };
      if (!Array.isArray(isolation.networkAllowlist) || isolation.networkAllowlist.length === 0) return { refuse: 'egress-allowlist profile with an empty allowlist' };
      try {
        rules = parseAllowlist(isolation.networkAllowlist);
      } catch (error) {
        return { refuse: (error as Error).message };
      }
    }
    const injected: Record<string, string> = {};
    for (const name of isolation.secrets) {
      const value = options.secrets?.[name];
      if (value === undefined) return { refuse: `secret ${name} is not provisioned on this runner` };
      injected[name] = value;
    }
    if (!Number.isInteger(isolation.memoryMb) || isolation.memoryMb <= 0) return { refuse: 'memoryMb must be a positive integer' };
    if (!Number.isInteger(isolation.pids) || isolation.pids <= 0) return { refuse: 'pids must be a positive integer' };
    if (!Number.isInteger(isolation.cpus) || isolation.cpus <= 0) return { refuse: 'cpus must be a positive integer' };

    const memoryByCgroup = cgroupProbe.ok;
    const inside = `/tool/${basename(snapshot)}`;
    const innerArgv = argv.map((a) => (a === snapshot ? inside : a));
    const mounts = rootMounts();
    // An interpreter outside /usr (e.g. a pinned Node build) is bound read-only at the same path.
    const interp = innerArgv[0] !== inside ? innerArgv[0]! : undefined;
    if (interp && !interp.startsWith('/usr/')) {
      mounts.push('--ro-bind', realpathSync(interp), interp);
    }

    // Disk I/O: limit the disks behind everything the run can read.
    let io: IoLimits | undefined;
    let ioUnavailable: string | undefined;
    if (!cgroupProbe.ok) ioUnavailable = cgroupProbe.reason;
    else if (!cgroupProbe.io.ok) ioUnavailable = cgroupProbe.io.reason;
    else {
      try {
        const paths = ['/usr', snapshotDir, ...(interp ? [realpathSync(interp)] : [])];
        const { devices, unbacked } = blockDevicesFor(paths);
        if (devices.length === 0) ioUnavailable = `no-block-device: ${unbacked.join(', ')}`;
        else io = { devices, ...ioLimits };
      } catch (error) {
        return { refuse: `could not resolve block devices for io.max: ${(error as Error).message}` };
      }
    }
    if (ioRequired && !io) return { refuse: `this runner requires cgroup io.max limits; ${ioUnavailable}` };

    // Memory: memory.max with a cgroup; otherwise RLIMIT_DATA at the profile's
    // budget on top of the interpreter's measured reservation (rlimit.ts).
    let baselineMb: number | undefined = 0;
    if (!memoryByCgroup && interp) {
      try {
        baselineMb = (await options.dataBaselineMb)?.get(interp);
      } catch (error) {
        return { refuse: `RLIMIT_DATA baseline measurement failed: ${(error as Error).message}` };
      }
    }
    if (baselineMb === undefined) return { refuse: `no measured RLIMIT_DATA baseline for interpreter ${interp}` };
    const dataLimitBytes = (isolation.memoryMb + baselineMb) * MIB;

    const fullEnv = { ...env, ...injected };
    const setenv = Object.entries(fullEnv).flatMap(([k, v]) => ['--setenv', k, v]);
    const fs =
      isolation.filesystem === 'workspace'
        ? ['--size', tmpfsBytes, '--tmpfs', '/workspace', '--chdir', '/workspace']
        : ['--chdir', '/tool'];
    const net = isolation.network === 'host' ? ['--share-net'] : [];
    const cpuCount = Math.max(1, Math.min(isolation.cpus, availableParallelism()));

    // Everything below is created per run and released in finish().
    let cgroup: RunCgroup | undefined;
    let proxy: EgressProxy | undefined;
    let helperDir: string | undefined;
    const release = async (): Promise<void> => {
      await proxy?.close();
      if (helperDir) rmSync(helperDir, { recursive: true, force: true });
    };
    const relay: string[] = [];
    try {
      if (cgroupProbe.ok) {
        cgroup = createRunCgroup(cgroupProbe.parent, runId, { memoryMb: isolation.memoryMb, pids: isolation.pids, cpus: isolation.cpus }, io);
      }
      if (rules.length > 0) {
        helperDir = mkdtempSync(join(tmpdir(), 'wasla-egress-'));
        chmodSync(helperDir, 0o700);
        writeFileSync(join(helperDir, 'relay.cjs'), RELAY_SOURCE, { mode: 0o400 });
        proxy = await startEgressProxy({
          socketPath: join(helperDir, 'proxy.sock'),
          allow: rules,
          allowNonPublic: options.egress?.allowNonPublic,
          lookup: options.egress?.lookup,
          maxConnections: options.egress?.maxConnections,
          maxBytesPerTunnel: options.egress?.maxBytesPerTunnel,
        });
        const node = realpathSync(process.execPath);
        if (!node.startsWith('/usr/')) mounts.push('--ro-bind', node, node);
        mounts.push('--bind', helperDir, '/run/wasla');
        relay.push(node, '/run/wasla/relay.cjs', '/run/wasla/proxy.sock', String(RELAY_PORT), '--');
        const proxyUrl = `http://127.0.0.1:${RELAY_PORT}`;
        for (const k of ['HTTPS_PROXY', 'https_proxy', 'HTTP_PROXY', 'http_proxy', 'ALL_PROXY']) setenv.push('--setenv', k, proxyUrl);
        setenv.push('--setenv', 'NO_PROXY', '', '--setenv', 'NODE_USE_ENV_PROXY', '1');
      }
    } catch (error) {
      await cgroup?.finish();
      await release();
      return { refuse: `could not prepare the sandbox: ${(error as Error).message}` };
    }

    const mover = cgroup ? ['/bin/sh', '-c', 'echo $$ > "$1" || exit 125; shift; exec "$@"', 'wasla-cgroup', cgroup.procsFile] : [];
    const wrapped = [
      ...mover,
      taskset,
      '-c',
      `0-${cpuCount - 1}`,
      bwrap,
      '--unshare-all',
      ...net,
      '--die-with-parent',
      '--new-session',
      '--seccomp',
      '3',
      '--clearenv',
      ...setenv,
      ...mounts,
      '--proc',
      '/proc',
      '--dev',
      '/dev',
      '--size',
      tmpfsBytes,
      '--tmpfs',
      '/tmp',
      '--ro-bind',
      snapshotDir,
      '/tool',
      ...fs,
      '--',
      ...relay,
      prlimit,
      // With a cgroup, memory.max bounds the whole tree; RLIMIT_DATA would
      // also count address-space reservations (V8 reserves its code range
      // up front) and refuse runtimes that never touch that memory.
      ...(memoryByCgroup ? [] : [`--data=${dataLimitBytes}`]),
      `--nproc=${isolation.pids}`,
      `--fsize=${tmpfsBytes}`,
      '--core=0',
      '--',
      ...innerArgv,
    ];
    const enforcement: Enforcement = {
      runner: 'bubblewrap',
      level: 'namespace-sandbox',
      seccomp: seccomp.digest,
      cgroup: Boolean(cgroup),
      io: Boolean(cgroup && io),
      network: isolation.network === 'host' ? 'host' : rules.length > 0 ? 'egress-proxy' : 'none',
    };
    const launch: Launch = {
      // The host-side env of bwrap itself carries nothing: everything the
      // tool sees is set explicitly with --setenv above.
      argv: wrapped,
      env: { PATH: '/usr/bin:/bin' },
      extraFds: [seccomp.program],
      enforcement,
      redact: Object.values(injected),
      killAll: () => cgroup?.kill(),
      finish: async () => {
        const facts: Record<string, unknown> = { seccompProfile: seccomp.name, tier: isolation.risk, production };
        if (cgroup) {
          const usage = await cgroup.finish();
          facts.cgroup = usage;
          // A cgroup that cannot be removed still holds a process of this run.
          if (!usage.removed) facts.cleanupError = `run cgroup not released: ${usage.leak}`;
        }
        else facts.cgroup = { unavailable: cgroupProbe.ok ? 'not created' : cgroupProbe.reason };
        facts.memory = memoryByCgroup
          ? { mode: 'cgroup', limitBytes: isolation.memoryMb * MIB }
          : { mode: 'rlimit-data', limitBytes: dataLimitBytes, interpreterBaselineBytes: baselineMb * MIB };
        if (!io) facts.io = { unavailable: ioUnavailable };
        if (proxy) facts.egress = proxy.log.map((e) => ({ ...e }));
        await release();
        return facts;
      },
    };
    return launch;
  };
}

export interface SandboxExecutor extends Executor {
  /**
   * Settles when the runner is ready to run every configured command: the
   * RLIMIT_DATA baselines (degraded no-cgroup mode only) are measured.
   * Rejects when an interpreter cannot start under the search ceiling; the
   * entry point awaits it before listening (fail closed).
   */
  ready: Promise<void>;
  /** What this sandbox would enforce per tier on this host (no tool is started to answer). */
  capabilities(): Promise<Omit<RunnerCapabilities, 'killSwitch'>>;
}

/** Per-tier report for a namespace sandbox, from the same probes the launcher refuses on. */
export function sandboxCapabilities(input: {
  production: boolean;
  seccomp: boolean;
  cgroup: CgroupProbe;
  requireVmForCritical: boolean;
  egress: boolean;
  ioRequired: boolean;
}): Omit<RunnerCapabilities, 'killSwitch'> {
  const tiers = {} as RunnerCapabilities['tiers'];
  for (const risk of ['low', 'medium', 'high', 'critical'] as const) {
    const required = requirementFor(risk, { production: input.production });
    let reason: string | undefined;
    if (required.level === 'vm' && input.requireVmForCritical) reason = 'critical-risk tools require a VM runner; the namespace sandbox never runs them';
    else if (required.seccomp && !input.seccomp) reason = `no seccomp profile for ${process.arch}`;
    else if (required.cgroup && !input.cgroup.ok) reason = `${risk} requires cgroup v2 limits: ${(input.cgroup as { reason: string }).reason}`;
    tiers[risk] = reason ? { runs: false, boundary: null, reason } : { runs: true, boundary: 'namespace-sandbox' };
  }
  return {
    runner: 'bwrap-sandbox',
    production: input.production,
    tiers,
    details: {
      seccomp: input.seccomp,
      cgroup: input.cgroup.ok ? { ok: true, io: input.cgroup.io.ok } : { ok: false, reason: input.cgroup.reason },
      ioLimitsRequired: input.ioRequired,
      egressProxy: input.egress,
    },
  };
}

export function createSandboxRunner(options: SandboxRunnerOptions): SandboxExecutor {
  for (const [name, path] of [
    ['bwrap', options.bwrapPath ?? '/usr/bin/bwrap'],
    ['prlimit', options.prlimitPath ?? '/usr/bin/prlimit'],
    ['taskset', options.tasksetPath ?? '/usr/bin/taskset'],
  ] as const) {
    if (!existsSync(path)) throw new Error(`sandbox runner requires ${name} at ${path}`);
  }
  if (options.production && !seccompProfile()) throw new Error(`no seccomp profile for ${process.arch}; refusing to start a production sandbox`);
  const cgroupProbe = options.cgroupProbe ?? (options.cgroupParent ? probeCgroupParent(options.cgroupParent) : { ok: false as const, reason: 'no cgroup parent configured' });
  if (options.production && !cgroupProbe.ok) throw new Error(`production runner requires delegated cgroup v2: ${cgroupProbe.reason}`);
  if (options.io?.required && !(cgroupProbe.ok && cgroupProbe.io.ok)) {
    throw new Error(`runner requires cgroup io.max limits: ${cgroupProbe.ok ? (cgroupProbe.io as { reason: string }).reason : cgroupProbe.reason}`);
  }
  // Without a cgroup, RLIMIT_DATA is the memory bound; measure what each
  // configured interpreter reserves for itself so the bound is memoryMb on top.
  let dataBaselineMb = options.dataBaselineMb;
  if (!cgroupProbe.ok && !dataBaselineMb) {
    const interpreters = Object.values(options.commands).flatMap((c) => (typeof c.interpreter === 'string' && isAbsolute(c.interpreter) && existsSync(c.interpreter) ? [c.interpreter] : []));
    dataBaselineMb = measureBaselines(interpreters, { bwrapPath: options.bwrapPath ?? '/usr/bin/bwrap', prlimitPath: options.prlimitPath ?? '/usr/bin/prlimit' });
  }
  const ready = Promise.resolve(dataBaselineMb).then(() => undefined);
  // Observed here so a runner nobody awaits does not crash the process with
  // an unhandled rejection; runs and `ready` still see the failure.
  ready.catch(() => undefined);
  const executor = createLocalRunner({ ...options, launcher: bwrapLauncher({ ...options, cgroupProbe, dataBaselineMb }) });
  const capabilities = async (): Promise<Omit<RunnerCapabilities, 'killSwitch'>> =>
    sandboxCapabilities({
      production: Boolean(options.production),
      seccomp: Boolean(seccompProfile()),
      cgroup: cgroupProbe,
      requireVmForCritical: options.requireVmForCritical ?? true,
      egress: Boolean(options.egress?.enabled),
      ioRequired: Boolean(options.io?.required),
    });
  return Object.assign(executor, { ready, capabilities });
}
