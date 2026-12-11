/**
 * cgroup v2 resource limits and accounting for sandboxed runs.
 *
 * rlimits bound one process at a time and cannot see a process tree's total
 * memory or CPU. A cgroup can: each run gets its own leaf cgroup under a
 * parent the runner owns (systemd `Delegate=yes`, or the CI setup in
 * `.github/workflows/ci.yml`), with `memory.max`, `memory.swap.max=0`,
 * `pids.max` and `cpu.max` written BEFORE the tool starts. The launch wrapper
 * moves itself into the leaf and only then `exec`s the sandbox, so no process
 * of the run ever exists outside it. On timeout or cancellation the whole
 * cgroup is killed with `cgroup.kill`, which also reaches processes that left
 * the process group.
 *
 * Detection is fail closed: `probeCgroupParent` proves, with a real process
 * move, that the parent is a v2 cgroup with memory+pids+cpu delegated to this
 * user. Anything less is reported as unavailable with the reason, and tiers
 * that require cgroups are refused rather than run with rlimits only.
 *
 * Disk I/O (`io.max`) is probed separately. When the parent has the `io`
 * controller it is enabled, and every run gets `rbps/wbps/riops/wiops` limits
 * on each whole disk backing the run's read paths (the interpreter, `/usr`
 * and the verified snapshot). They are written before the tool starts and
 * read back; any failure refuses the run, so a delegated io controller is
 * fail closed. When `io` is not delegated, or the paths sit on no block
 * device (tmpfs, overlay without a backing disk), the run is degraded: it is
 * allowed, `facts.io.unavailable` says why, and the attestation carries
 * `io: false`. A runner configured with `io.required` (env
 * `RUNNER_REQUIRE_IO_LIMITS=1`) refuses instead. Writes to the private
 * tmpfs `/tmp` and `/workspace` are memory, so `memory.max` bounds them,
 * not `io.max`.
 */

import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, realpathSync, rmdirSync, statSync, writeFileSync } from 'node:fs';
import { basename, dirname, isAbsolute, join } from 'node:path';
import { randomUUID } from 'node:crypto';
import { setTimeout as delay } from 'node:timers/promises';

export const CGROUP_ROOT = '/sys/fs/cgroup';
export const REQUIRED_CONTROLLERS = ['memory', 'pids', 'cpu'] as const;

/** `io` says whether the io controller is enabled for run cgroups under `parent`. */
export type IoProbe = { ok: true } | { ok: false; reason: string };
export type CgroupProbe = { ok: true; parent: string; io: IoProbe } | { ok: false; reason: string };

function read(path: string): string {
  return readFileSync(path, 'utf8');
}

export function probeCgroupParent(parent: string | undefined): CgroupProbe {
  if (!parent) return { ok: false, reason: 'no cgroup parent configured (RUNNER_CGROUP_PARENT)' };
  if (!isAbsolute(parent) || !(parent === CGROUP_ROOT || parent.startsWith(`${CGROUP_ROOT}/`)) || parent.includes('..')) {
    return { ok: false, reason: `cgroup parent ${parent} is not under ${CGROUP_ROOT}` };
  }
  if (!existsSync(join(CGROUP_ROOT, 'cgroup.controllers'))) {
    return { ok: false, reason: 'cgroup v2 unified hierarchy is not mounted at /sys/fs/cgroup' };
  }
  if (!existsSync(join(parent, 'cgroup.controllers'))) return { ok: false, reason: `${parent} is not a cgroup v2 directory` };
  let io: IoProbe = { ok: true };
  try {
    const available = read(join(parent, 'cgroup.controllers')).trim().split(/\s+/);
    const missing = REQUIRED_CONTROLLERS.filter((c) => !available.includes(c));
    if (missing.length) return { ok: false, reason: `controllers not delegated to ${parent}: ${missing.join(', ')}` };
    let enabled = read(join(parent, 'cgroup.subtree_control')).trim().split(/\s+/);
    const toEnable = REQUIRED_CONTROLLERS.filter((c) => !enabled.includes(c));
    if (toEnable.length) {
      writeFileSync(join(parent, 'cgroup.subtree_control'), toEnable.map((c) => `+${c}`).join(' '));
      enabled = read(join(parent, 'cgroup.subtree_control')).trim().split(/\s+/);
    }
    const off = REQUIRED_CONTROLLERS.filter((c) => !enabled.includes(c));
    if (off.length) return { ok: false, reason: `cannot enable ${off.join(', ')} in ${parent}/cgroup.subtree_control` };
    if (!available.includes('io')) {
      io = { ok: false, reason: `io controller not delegated to ${parent}` };
    } else {
      if (!enabled.includes('io')) {
        try {
          writeFileSync(join(parent, 'cgroup.subtree_control'), '+io');
        } catch (error) {
          io = { ok: false, reason: `cannot enable io in ${parent}/cgroup.subtree_control: ${(error as NodeJS.ErrnoException).code ?? (error as Error).message}` };
        }
        enabled = read(join(parent, 'cgroup.subtree_control')).trim().split(/\s+/);
      }
      if (io.ok && !enabled.includes('io')) io = { ok: false, reason: `io did not enable in ${parent}/cgroup.subtree_control` };
    }
  } catch (error) {
    return { ok: false, reason: `cannot configure ${parent}: ${(error as NodeJS.ErrnoException).code ?? (error as Error).message}` };
  }
  // Prove a process can be moved in (delegation also needs write access to
  // the common ancestor's cgroup.procs, which no file mode check reveals).
  const probe = join(parent, `probe-${randomUUID()}`);
  try {
    mkdirSync(probe);
    const moved = spawnSync('/bin/sh', ['-c', 'echo $$ > "$1" && cat /proc/self/cgroup', 'wasla-cg-probe', join(probe, 'cgroup.procs')], {
      encoding: 'utf8',
      env: { PATH: '/usr/bin:/bin' },
    });
    if (moved.status !== 0) return { ok: false, reason: `cannot move a process into ${parent}: ${moved.stderr.trim() || `exit ${moved.status}`}` };
    if (!moved.stdout.includes(probe.slice(CGROUP_ROOT.length))) return { ok: false, reason: 'process move did not take effect' };
    return { ok: true, parent, io };
  } catch (error) {
    return { ok: false, reason: `cannot create a child cgroup in ${parent}: ${(error as NodeJS.ErrnoException).code ?? (error as Error).message}` };
  } finally {
    removeCgroup(probe);
  }
}

/**
 * Synchronous removal of a cgroup that never held a run (the probe, or a
 * leaf whose limits failed to apply). Returns whether it is gone.
 */
function removeCgroup(dir: string): boolean {
  for (let i = 0; i < 50; i += 1) {
    try {
      if (!existsSync(dir)) return true;
      rmdirSync(dir);
      return true;
    } catch {
      // EBUSY while the probe shell is being reaped
      spawnSync('/bin/sleep', ['0.02']);
    }
  }
  return !existsSync(dir);
}

/** How long a run's teardown waits for its cgroup to empty and disappear. */
export const CGROUP_TEARDOWN_MS = 10_000;

/**
 * Kills everything in a run's cgroup and removes it, without blocking the
 * event loop. `rmdir` on a cgroup only succeeds once it holds no process, so
 * a successful removal is itself the proof that no descendant survived.
 * Returns `{ removed: false, reason }` instead of giving up silently.
 */
async function teardownRunCgroup(dir: string, kill: () => void, deadlineMs: number): Promise<{ removed: true } | { removed: false; reason: string }> {
  const deadline = Date.now() + deadlineMs;
  let lastError = '';
  for (let attempt = 0; ; attempt += 1) {
    if (!existsSync(dir)) return { removed: true };
    const populated = !/populated 0/.test(tryRead(join(dir, 'cgroup.events')) ?? 'populated 0');
    if (populated) {
      // Re-issued on every attempt: a process that was mid-fork when the
      // first kill landed is still in the cgroup and gets the next one.
      kill();
      lastError = 'cgroup still populated';
    } else {
      try {
        rmdirSync(dir);
        return { removed: true };
      } catch (error) {
        lastError = (error as NodeJS.ErrnoException).code ?? (error as Error).message;
      }
    }
    if (Date.now() >= deadline) return { removed: false, reason: `${dir} not removed after ${deadlineMs}ms: ${lastError}` };
    await delay(Math.min(100, 10 * (attempt + 1)));
  }
}

export interface CgroupLimits {
  memoryMb: number;
  pids: number;
  cpus: number;
}

export interface IoLimits {
  /** Whole-disk `MAJ:MIN` numbers to limit (see `blockDevicesFor`). */
  devices: string[];
  rbpsBytes: number;
  wbpsBytes: number;
  riops: number;
  wiops: number;
}

export const DEFAULT_IO_LIMITS = Object.freeze({ rbpsBytes: 100 * 1024 * 1024, wbpsBytes: 50 * 1024 * 1024, riops: 4000, wiops: 2000 });

/** Linux dev_t split (glibc encoding, as returned by stat with bigint). */
export function splitDev(dev: bigint): [number, number] {
  const major = Number(((dev >> 8n) & 0xfffn) | ((dev >> 32n) & ~0xfffn));
  const minor = Number((dev & 0xffn) | ((dev >> 12n) & ~0xffn));
  return [major, minor];
}

/**
 * The whole block devices that back `paths`. Partitions resolve to their
 * disk, since io.max applies to whole devices. Paths on a device with major 0
 * (tmpfs, overlayfs, btrfs subvolume anon devs) have no block device to limit
 * and are reported in `unbacked`.
 */
export function blockDevicesFor(paths: string[], sysDevBlock = '/sys/dev/block'): { devices: string[]; unbacked: string[] } {
  const devices = new Set<string>();
  const unbacked: string[] = [];
  for (const path of paths) {
    const [major, minor] = splitDev(statSync(path, { bigint: true }).dev);
    const id = `${major}:${minor}`;
    const sys = join(sysDevBlock, id);
    if (major === 0 || !existsSync(sys)) {
      unbacked.push(path);
      continue;
    }
    if (existsSync(join(sys, 'partition'))) {
      const disk = dirname(realpathSync(sys));
      const devId = tryRead(join(disk, 'dev'))?.trim();
      if (!devId || !/^\d+:\d+$/.test(devId)) throw new Error(`cannot resolve the disk of partition ${id} (${basename(realpathSync(sys))})`);
      devices.add(devId);
    } else {
      devices.add(id);
    }
  }
  return { devices: [...devices].sort(), unbacked };
}

export interface IoUsage {
  /** Per device: bytes and operations seen by the run's cgroup. */
  stat: Record<string, { rbytes: number; wbytes: number; rios: number; wios: number }>;
  limits: Record<string, string>;
}

export interface CgroupUsage {
  memoryPeakBytes: number | null;
  oomKills: number;
  pidsPeak: number | null;
  cpuUsageUsec: number | null;
  limits: { memoryMaxBytes: number; pidsMax: number; cpuMax: string };
  /** Present when the run had io.max limits. */
  io?: IoUsage;
  /**
   * The run's leaf cgroup was removed. `rmdir` only succeeds on an empty
   * cgroup, so `true` proves that no process of the run outlived it.
   */
  removed: boolean;
  /** Why the cgroup could not be removed (`removed: false` only). */
  leak?: string;
}

export interface RunCgroup {
  dir: string;
  procsFile: string;
  kill(): void;
  /** Reads accounting, kills anything left, removes the cgroup (reports `removed`). */
  finish(): Promise<CgroupUsage>;
}

function num(text: string | undefined): number | null {
  if (text === undefined) return null;
  const n = Number(text.trim());
  return Number.isFinite(n) ? n : null;
}

function keyed(path: string): Record<string, string> {
  try {
    return Object.fromEntries(
      read(path)
        .trim()
        .split('\n')
        .map((line) => line.split(/\s+/) as [string, string]),
    );
  } catch {
    return {};
  }
}

function tryRead(path: string): string | undefined {
  try {
    return read(path);
  } catch {
    return undefined;
  }
}

/** Creates a leaf cgroup for one run with limits written before anything joins it. Throws on any failure. */
export function createRunCgroup(parent: string, runId: string, limits: CgroupLimits, io?: IoLimits, teardownMs = CGROUP_TEARDOWN_MS): RunCgroup {
  const safe = runId.replace(/[^A-Za-z0-9_.-]/g, '_').slice(0, 64);
  const dir = join(parent, `run-${safe}-${randomUUID().slice(0, 8)}`);
  mkdirSync(dir);
  const memoryMaxBytes = limits.memoryMb * 1024 * 1024;
  const cpuMax = `${limits.cpus * 100000} 100000`;
  try {
    writeFileSync(join(dir, 'memory.max'), String(memoryMaxBytes));
    writeFileSync(join(dir, 'memory.swap.max'), '0');
    writeFileSync(join(dir, 'pids.max'), String(limits.pids));
    writeFileSync(join(dir, 'cpu.max'), cpuMax);
    // Read back: a limit that did not stick is not a limit.
    if (num(read(join(dir, 'memory.max'))) !== memoryMaxBytes) throw new Error('memory.max did not apply');
    if (num(read(join(dir, 'pids.max'))) !== limits.pids) throw new Error('pids.max did not apply');
    if (io) {
      if (io.devices.length === 0) throw new Error('io limits requested for no device');
      for (const device of io.devices) {
        const line = ioLine(device, io);
        writeFileSync(join(dir, 'io.max'), line);
        const applied = ioMax(dir)[device];
        if (applied !== line.slice(device.length + 1)) throw new Error(`io.max did not apply for ${device} (read back ${applied ?? 'nothing'})`);
      }
    }
  } catch (error) {
    removeCgroup(dir);
    throw error;
  }
  const kill = (): void => {
    try {
      writeFileSync(join(dir, 'cgroup.kill'), '1');
    } catch {
      /* already gone */
    }
  };
  return {
    dir,
    procsFile: join(dir, 'cgroup.procs'),
    kill,
    async finish(): Promise<CgroupUsage> {
      const usage: CgroupUsage = {
        memoryPeakBytes: num(tryRead(join(dir, 'memory.peak'))),
        oomKills: num(keyed(join(dir, 'memory.events')).oom_kill) ?? 0,
        pidsPeak: num(tryRead(join(dir, 'pids.peak'))),
        cpuUsageUsec: num(keyed(join(dir, 'cpu.stat')).usage_usec),
        limits: { memoryMaxBytes, pidsMax: limits.pids, cpuMax },
        removed: false,
      };
      if (io) usage.io = { stat: ioStat(dir), limits: ioMax(dir) };
      kill();
      const gone = await teardownRunCgroup(dir, kill, teardownMs);
      usage.removed = gone.removed;
      if (!gone.removed) usage.leak = gone.reason;
      return usage;
    },
  };
}

function ioLine(device: string, io: IoLimits): string {
  return `${device} rbps=${io.rbpsBytes} wbps=${io.wbpsBytes} riops=${io.riops} wiops=${io.wiops}`;
}

/** `io.max` as `{ "MAJ:MIN": "rbps=... wbps=... riops=... wiops=..." }`. */
function ioMax(dir: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const line of (tryRead(join(dir, 'io.max')) ?? '').trim().split('\n')) {
    const [device, ...rest] = line.trim().split(/\s+/);
    if (device && rest.length) out[device] = rest.join(' ');
  }
  return out;
}

function ioStat(dir: string): IoUsage['stat'] {
  const out: IoUsage['stat'] = {};
  for (const line of (tryRead(join(dir, 'io.stat')) ?? '').trim().split('\n')) {
    const [device, ...rest] = line.trim().split(/\s+/);
    if (!device) continue;
    const kv = Object.fromEntries(rest.map((p) => p.split('=') as [string, string]));
    out[device] = { rbytes: Number(kv.rbytes ?? 0), wbytes: Number(kv.wbytes ?? 0), rios: Number(kv.rios ?? 0), wios: Number(kv.wios ?? 0) };
  }
  return out;
}
