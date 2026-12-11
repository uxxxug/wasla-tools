/**
 * RLIMIT_DATA in the degraded (no cgroup) memory mode.
 *
 * The real memory limit is cgroup v2 `memory.max`: it counts pages a run
 * actually uses, across its whole process tree. Without a delegated cgroup
 * the only per-process bound left is `RLIMIT_DATA`, and that counts
 * *reserved* private writable address space, touched or not. Runtimes reserve
 * large writable regions at start: Node 26 (V8 14) maps a 512 MiB `rwx` code
 * range before running a line of JavaScript, where Node 22 mapped it
 * `PROT_NONE`. A limit of `memoryMb` therefore refused Node 26 at startup
 * ("Failed to reserve virtual memory for CodeRange") while bounding nothing
 * useful.
 *
 * The fix measures, once per configured interpreter, the smallest
 * RLIMIT_DATA under which it starts and exits cleanly. It measures inside
 * the same kind of namespace sandbox, with an empty program on stdin. The
 * run's limit becomes `memoryMb + baseline`, so the tool gets exactly its
 * profile's budget on top of the runtime's own reservation. Both numbers are
 * attested in the run's facts. An interpreter that cannot start under the
 * search ceiling is a construction error (fail closed). Production never uses
 * this mode: it requires the cgroup (`sandbox.ts`, `main.ts`).
 */

import { spawnSync } from 'node:child_process';
import { realpathSync, statSync } from 'node:fs';

export const MIB = 1024 * 1024;
/** Search ceiling for an interpreter's own reservation. */
export const MAX_BASELINE_MB = 4096;
/** Resolution of the search; the result is rounded up to this. */
export const BASELINE_STEP_MB = 16;
/**
 * Per probe. Some runtimes hang instead of exiting when a reservation fails
 * (Node 22 retries allocation under a tiny RLIMIT_DATA), so a probe that does
 * not finish in time counts as "does not start".
 */
export const PROBE_TIMEOUT_MS = 3_000;

export interface BaselineTools {
  bwrapPath: string;
  prlimitPath: string;
}

function startsUnder(interpreter: string, limitMb: number, tools: BaselineTools): boolean {
  const r = spawnSync(
    tools.bwrapPath,
    [
      '--unshare-all',
      '--die-with-parent',
      '--ro-bind',
      '/',
      '/',
      '--proc',
      '/proc',
      '--dev',
      '/dev',
      '--tmpfs',
      '/tmp',
      '--clearenv',
      '--setenv',
      'PATH',
      '/usr/bin:/bin',
      '--',
      tools.prlimitPath,
      `--data=${limitMb * MIB}`,
      '--core=0',
      '--',
      interpreter,
    ],
    { input: '', timeout: PROBE_TIMEOUT_MS, killSignal: 'SIGKILL', stdio: ['pipe', 'ignore', 'ignore'] },
  );
  return r.status === 0;
}

/**
 * Smallest RLIMIT_DATA (MiB, rounded up to BASELINE_STEP_MB) under which
 * `interpreter` starts with an empty program and exits 0. Throws when it
 * cannot start even at MAX_BASELINE_MB.
 */
export function measureDataBaselineMb(interpreter: string, tools: BaselineTools): number {
  if (!startsUnder(interpreter, MAX_BASELINE_MB, tools)) {
    throw new Error(`interpreter ${interpreter} does not start under RLIMIT_DATA ${MAX_BASELINE_MB} MiB (or does not accept an empty program on stdin)`);
  }
  let lo = 0; // known failing (or untested) bound, in steps
  let hi = MAX_BASELINE_MB / BASELINE_STEP_MB; // known passing bound, in steps
  while (hi - lo > 1) {
    const mid = Math.floor((lo + hi) / 2);
    if (startsUnder(interpreter, mid * BASELINE_STEP_MB, tools)) hi = mid;
    else lo = mid;
  }
  return hi * BASELINE_STEP_MB;
}

/** Process-wide cache keyed by the interpreter's real file identity. */
const cache = new Map<string, number>();

/** Measures every distinct interpreter once (per process and binary). */
export function measureBaselines(interpreters: Iterable<string>, tools: BaselineTools): Map<string, number> {
  const out = new Map<string, number>();
  for (const interp of interpreters) {
    if (out.has(interp)) continue;
    const real = realpathSync(interp);
    const st = statSync(real);
    const key = `${real}\0${st.dev}:${st.ino}:${st.size}:${st.mtimeMs}\0${tools.bwrapPath}\0${tools.prlimitPath}`;
    let mb = cache.get(key);
    if (mb === undefined) {
      mb = measureDataBaselineMb(interp, tools);
      cache.set(key, mb);
    }
    out.set(interp, mb);
  }
  return out;
}
