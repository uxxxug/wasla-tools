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
 * | `network: 'egress-allowlist'` | **refused** — bubblewrap cannot filter egress; needs the container runner |
 * | `network: 'host'` | refused unless `allowHostNetwork` is set by the operator |
 * | `filesystem: 'read-only'` | host `/usr` read-only, artifact read-only at `/tool`, private size-capped `/tmp` |
 * | `filesystem: 'workspace'` | as above plus a private size-capped writable `/workspace` (cwd) |
 * | `memoryMb` | `RLIMIT_DATA` via `prlimit` inside the sandbox (private writable memory) |
 * | `pids` | new PID namespace + `RLIMIT_NPROC` inside the new user namespace |
 * | `cpus` | CPU affinity (`taskset`) to that many cores |
 * | `secrets` | only the named secrets are injected; a named secret that is not provisioned is a refusal |
 *
 * What it does NOT provide (documented in docs/TOOL_PLANE.md §runner): cgroup
 * accounting, seccomp syscall filtering beyond bubblewrap defaults, and a
 * separate kernel. Tools rated `critical` should run in a VM/microVM runner;
 * `requireVmForCritical` (default true) refuses them here.
 */

import { existsSync, lstatSync, realpathSync } from 'node:fs';
import { availableParallelism } from 'node:os';
import { basename } from 'node:path';
import type { Executor } from '../orchestrator.js';
import { createLocalRunner, type Launcher, type LocalRunnerOptions } from './local.js';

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

  return ({ argv, snapshot, snapshotDir, isolation, env }) => {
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
    if (isolation.network === 'egress-allowlist') {
      return { refuse: 'egress allowlist cannot be enforced by the bubblewrap runner' };
    }
    if (isolation.network === 'host' && !options.allowHostNetwork) {
      return { refuse: 'host network not allowed by this runner' };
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

    const inside = `/tool/${basename(snapshot)}`;
    const innerArgv = argv.map((a) => (a === snapshot ? inside : a));
    const mounts = rootMounts();
    // An interpreter outside /usr (e.g. a pinned Node build) is bound read-only at the same path.
    const interp = innerArgv[0] !== inside ? innerArgv[0]! : undefined;
    if (interp && !interp.startsWith('/usr/')) {
      mounts.push('--ro-bind', realpathSync(interp), interp);
    }

    const fullEnv = { ...env, ...injected };
    const setenv = Object.entries(fullEnv).flatMap(([k, v]) => ['--setenv', k, v]);
    const fs =
      isolation.filesystem === 'workspace'
        ? ['--size', tmpfsBytes, '--tmpfs', '/workspace', '--chdir', '/workspace']
        : ['--chdir', '/tool'];
    const net = isolation.network === 'host' ? ['--share-net'] : [];
    const cpuCount = Math.max(1, Math.min(isolation.cpus, availableParallelism()));

    const wrapped = [
      taskset,
      '-c',
      `0-${cpuCount - 1}`,
      bwrap,
      '--unshare-all',
      ...net,
      '--die-with-parent',
      '--new-session',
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
      prlimit,
      `--data=${isolation.memoryMb * 1024 * 1024}`,
      `--nproc=${isolation.pids}`,
      `--fsize=${tmpfsBytes}`,
      '--core=0',
      '--',
      ...innerArgv,
    ];
    // The host-side env of bwrap itself carries nothing: everything the tool
    // sees is set explicitly with --setenv above.
    return { argv: wrapped, env: { PATH: '/usr/bin:/bin' } };
  };
}

export function createSandboxRunner(options: SandboxRunnerOptions): Executor {
  for (const [name, path] of [
    ['bwrap', options.bwrapPath ?? '/usr/bin/bwrap'],
    ['prlimit', options.prlimitPath ?? '/usr/bin/prlimit'],
    ['taskset', options.tasksetPath ?? '/usr/bin/taskset'],
  ] as const) {
    if (!existsSync(path)) throw new Error(`sandbox runner requires ${name} at ${path}`);
  }
  return createLocalRunner({ ...options, launcher: bwrapLauncher(options) });
}
