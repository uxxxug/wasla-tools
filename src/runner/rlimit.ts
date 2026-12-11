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
 * RLIMIT_DATA under which it starts and exits cleanly (asynchronously, so a
 * measurement never blocks the runner's event loop). It measures inside
 * the same kind of namespace sandbox, with an empty program on stdin. The
 * run's limit becomes `memoryMb + baseline`, so the tool gets exactly its
 * profile's budget on top of the runtime's own reservation. Both numbers are
 * attested in the run's facts. An interpreter that cannot start under the
 * search ceiling is a construction error (fail closed). Production never uses
 * this mode: it requires the cgroup (`sandbox.ts`, `main.ts`).
 *
 * Search order matters. Under a limit far below its reservation a runtime
 * may not fail but hang (Node 22 and 26 both spin retrying allocation at
 * 16-32 MiB, measured), so a probe that times out costs the whole
 * PROBE_TIMEOUT_MS. A bisection from 0 walks straight into those limits. The
 * search therefore descends from the ceiling by halving until the first
 * failure and probes only inside that last bracket (in parallel). Only an
 * interpreter whose reservation is within 2x of the hang zone (Node 22 starts
 * at 64 MiB with a piped stdin) pays one timed-out probe, once per process;
 * the entry point awaits it (`SandboxExecutor.ready`) before listening.
 */

import { spawn } from 'node:child_process';
import { realpathSync, statSync } from 'node:fs';

export const MIB = 1024 * 1024;
/** Search ceiling for an interpreter's own reservation. */
export const MAX_BASELINE_MB = 4096;
/** Resolution of the search; the result is rounded up to this. */
export const BASELINE_STEP_MB = 16;
/**
 * Per probe. A runtime that hangs under a tiny RLIMIT_DATA instead of
 * exiting counts as "does not start" once this elapses.
 */
export const PROBE_TIMEOUT_MS = 3_000;

export interface BaselineTools {
  bwrapPath: string;
  prlimitPath: string;
}

/** One probe: does `interpreter` start and exit 0 under RLIMIT_DATA `limitMb`? */
export function startsUnder(interpreter: string, limitMb: number, tools: BaselineTools): Promise<boolean> {
  return new Promise((resolve) => {
    const child = spawn(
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
      { stdio: ['pipe', 'ignore', 'ignore'] },
    );
    const timer = setTimeout(() => child.kill('SIGKILL'), PROBE_TIMEOUT_MS);
    child.stdin.on('error', () => {
      /* the probe may exit before reading */
    });
    child.stdin.end('');
    child.once('error', () => {
      clearTimeout(timer);
      resolve(false);
    });
    child.once('close', (code) => {
      clearTimeout(timer);
      resolve(code === 0);
    });
  });
}

/**
 * Smallest RLIMIT_DATA (MiB, rounded up to BASELINE_STEP_MB) under which
 * `interpreter` starts with an empty program and exits 0. Rejects when it
 * cannot start even at MAX_BASELINE_MB.
 */
export async function measureDataBaselineMb(interpreter: string, tools: BaselineTools): Promise<number> {
  if (!(await startsUnder(interpreter, MAX_BASELINE_MB, tools))) {
    throw new Error(`interpreter ${interpreter} does not start under RLIMIT_DATA ${MAX_BASELINE_MB} MiB (or does not accept an empty program on stdin)`);
  }
  // Descend by halving: hi passes; stop at the first failing lo.
  let hi = MAX_BASELINE_MB / BASELINE_STEP_MB; // in steps, known passing
  let lo = 0; // in steps, known failing (0 = nothing below hi was tried)
  while (hi > 1) {
    const next = Math.floor(hi / 2);
    if (await startsUnder(interpreter, next * BASELINE_STEP_MB, tools)) hi = next;
    else {
      lo = next;
      break;
    }
  }
  // Every candidate strictly between lo and hi, probed together.
  const candidates: number[] = [];
  for (let step = lo + 1; step < hi; step += 1) candidates.push(step);
  const results = await Promise.all(candidates.map((step) => startsUnder(interpreter, step * BASELINE_STEP_MB, tools)));
  // Smallest candidate above which every candidate passes: a limit that
  // passes once but fails one step higher is noise, not a baseline.
  let best = hi;
  for (let i = candidates.length - 1; i >= 0; i -= 1) {
    if (!results[i]) break;
    best = candidates[i]!;
  }
  return best * BASELINE_STEP_MB;
}

/** Process-wide cache keyed by the interpreter's real file identity; concurrent callers share one measurement. */
const cache = new Map<string, Promise<number>>();

/** Measures every distinct interpreter once (per process and binary). */
export async function measureBaselines(interpreters: Iterable<string>, tools: BaselineTools): Promise<Map<string, number>> {
  const pending = new Map<string, Promise<number>>();
  for (const interp of interpreters) {
    if (pending.has(interp)) continue;
    const real = realpathSync(interp);
    const st = statSync(real);
    const key = `${real}\0${st.dev}:${st.ino}:${st.size}:${st.mtimeMs}\0${tools.bwrapPath}\0${tools.prlimitPath}`;
    let mb = cache.get(key);
    if (mb === undefined) {
      mb = measureDataBaselineMb(interp, tools);
      cache.set(key, mb);
      // A failed measurement is not cached: the next runner retries it.
      mb.catch(() => cache.delete(key));
    }
    pending.set(interp, mb);
  }
  const out = new Map<string, number>();
  for (const [interp, mb] of pending) out.set(interp, await mb);
  return out;
}
