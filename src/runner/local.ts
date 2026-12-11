/**
 * Local execution runner.
 *
 * The control plane refuses to execute anything itself; it forwards to a
 * runner. Until now no runner existed, so every run ended in "no runner
 * configured", and the isolation story was a plan without an executor. This
 * module is a runner for development and CI: it starts one child process per
 * invocation, with a scrubbed environment, a hard wall-clock kill that does
 * not depend on the child cooperating, a stdout cap, and a measured digest of
 * the artifact it ran.
 *
 * It is **not** a security sandbox: the child shares the host kernel and
 * filesystem, so it cannot prove isolation. What it does prove is that the
 * control-plane protocol (command lookup, timeout, digest, output contract)
 * works against a real process, which is what `docs/TOOL_PLANE.md` could not
 * claim before. A container/VM runner keeps the same interface.
 */

import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { chmodSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, isAbsolute, join } from 'node:path';
import type { IsolationProfile } from '../contracts.js';
import type { Executor } from '../orchestrator.js';

export interface RunnerCommand {
  /**
   * Absolute path of the reviewed artifact. Its bytes are read ONCE, hashed,
   * compared with the manifest digest, and copied into a private snapshot;
   * the snapshot — never the original path — is what runs. So the file that
   * was verified is, byte for byte, the file that executes (no TOCTOU, no
   * "verify one path, run another").
   */
  artifactPath: string;
  /**
   * Optional absolute path of an interpreter (e.g. `/usr/bin/node`). The
   * runner builds argv itself as `[interpreter, snapshot, ...args]`; there is
   * no free-form command, so the executed program cannot differ from the
   * verified artifact. Interpreter flags are not accepted: flags such as
   * `-e`/`--eval`/`--require`/`--import` would let the interpreter run code
   * other than the artifact.
   */
  interpreter?: string;
  /** Optional pinned `sha256:` digest of the interpreter binary. */
  interpreterDigest?: string;
  /** Arguments passed to the artifact (after it in argv). */
  args?: string[];
  cwd?: string;
}

/**
 * Validates a command table at construction time (fail closed). Exported so
 * provisioning code and tests can reuse the same rules.
 */
export function validateRunnerCommand(id: string, entry: RunnerCommand): string[] {
  const problems: string[] = [];
  const legacy = entry as unknown as { command?: unknown };
  if (legacy.command !== undefined) {
    problems.push(`${id}: free-form "command" is not supported; use artifactPath (+ interpreter/args) so the verified file is the one executed`);
  }
  if (typeof entry.artifactPath !== 'string' || !isAbsolute(entry.artifactPath)) {
    problems.push(`${id}: artifactPath must be an absolute path`);
  }
  if (entry.interpreter !== undefined && (typeof entry.interpreter !== 'string' || !isAbsolute(entry.interpreter))) {
    problems.push(`${id}: interpreter must be an absolute path (no PATH lookup)`);
  }
  if (entry.interpreterDigest !== undefined && !/^sha256:[a-f0-9]{64}$/.test(entry.interpreterDigest)) {
    problems.push(`${id}: interpreterDigest must be sha256:<64 hex>`);
  }
  if (entry.args !== undefined && (!Array.isArray(entry.args) || entry.args.some((a) => typeof a !== 'string'))) {
    problems.push(`${id}: args must be an array of strings`);
  }
  return problems;
}

export interface LocalRunnerOptions {
  /**
   * Command table, provisioned out of band. The control plane never sends a
   * command, so a compromised caller cannot turn the runner into a shell.
   */
  commands: Record<string, RunnerCommand>;
  /** Max bytes kept from stdout before the child is killed. */
  maxOutputBytes?: number;
  /** Environment passed to the child. Nothing is inherited by default. */
  env?: Record<string, string>;
  /** Extra wall-clock grace after SIGTERM before SIGKILL. */
  killGraceMs?: number;
  /**
   * Optional launcher that wraps the final argv (e.g. in a sandbox) and may
   * refuse to run a profile it cannot enforce. Used by `createSandboxRunner`.
   */
  launcher?: Launcher;
}

export interface LaunchContext {
  argv: string[];
  snapshot: string;
  snapshotDir: string;
  cwd: string | undefined;
  isolation: IsolationProfile;
  env: Record<string, string>;
}

/** Returns the wrapped argv/env, or `{ refuse }` when the profile cannot be enforced. */
export type Launcher = (ctx: LaunchContext) => { argv: string[]; env: Record<string, string>; cwd?: string } | { refuse: string };

export function sha256File(path: string): string {
  try {
    return `sha256:${createHash('sha256').update(readFileSync(path)).digest('hex')}`;
  } catch {
    return '';
  }
}

function killGroup(pid: number | undefined, signal: NodeJS.Signals): void {
  if (!pid) return;
  try {
    // Negative pid targets the process group, so a child that forked cannot
    // outlive the timeout by detaching.
    process.kill(-pid, signal);
  } catch {
    try {
      process.kill(pid, signal);
    } catch {
      /* already gone */
    }
  }
}

function sha256Bytes(bytes: Buffer): string {
  return `sha256:${createHash('sha256').update(bytes).digest('hex')}`;
}

export function createLocalRunner(options: LocalRunnerOptions): Executor {
  const problems = Object.entries(options.commands).flatMap(([id, entry]) => validateRunnerCommand(id, entry));
  if (problems.length > 0) {
    throw new Error(`invalid runner command table: ${problems.join('; ')}`);
  }
  const maxOutputBytes = options.maxOutputBytes ?? 1_000_000;
  const graceMs = options.killGraceMs ?? 250;

  return {
    async execute({ runId, tool, isolation, capability, input, timeoutMs, signal }) {
      const entry = options.commands[tool.manifest.id];
      const started = Date.now();
      if (!entry) {
        return { ok: false, detail: `runner has no command for ${tool.manifest.id}`, measuredDigest: '', durationMs: 0 };
      }
      if (signal?.aborted) {
        return { ok: false, detail: 'cancelled before start', measuredDigest: '', durationMs: 0 };
      }
      // The reviewed digest is checked BEFORE the child starts: bytes that were
      // never scanned must never run, not run and then be refused. It is
      // measured again after exit, so a tool that rewrites its own artifact is
      // refused as well.
      const expectedDigest = tool.manifest.source?.digest ?? '';
      if (!expectedDigest) {
        return { ok: false, detail: 'no reviewed digest for this tool; not executed', measuredDigest: '', durationMs: 0 };
      }
      let bytes: Buffer;
      try {
        bytes = readFileSync(realpathSync(entry.artifactPath));
      } catch {
        return { ok: false, detail: `artifact digest unreadable is not the reviewed ${expectedDigest}; not executed`, measuredDigest: '', durationMs: 0 };
      }
      const before = sha256Bytes(bytes);
      if (before !== expectedDigest) {
        return {
          ok: false,
          detail: `artifact digest ${before} is not the reviewed ${expectedDigest}; not executed`,
          measuredDigest: before,
          durationMs: 0,
        };
      }
      if (entry.interpreter && entry.interpreterDigest) {
        const interp = sha256File(realpathSync(entry.interpreter));
        if (interp !== entry.interpreterDigest) {
          return {
            ok: false,
            detail: `interpreter digest ${interp || 'unreadable'} is not the pinned ${entry.interpreterDigest}; not executed`,
            measuredDigest: before,
            durationMs: 0,
          };
        }
      }
      // Snapshot the exact verified bytes into a private directory and run the
      // snapshot: a swap of the original path after the check cannot change
      // what executes.
      const snapshotDir = mkdtempSync(join(tmpdir(), 'wasla-run-'));
      chmodSync(snapshotDir, 0o700);
      const snapshot = join(snapshotDir, basename(entry.artifactPath));
      writeFileSync(snapshot, bytes, { mode: 0o500 });
      const argv = entry.interpreter
        ? [entry.interpreter, snapshot, ...(entry.args ?? [])]
        : [snapshot, ...(entry.args ?? [])];

      const env: Record<string, string> = {
        PATH: '/usr/local/bin:/usr/bin:/bin',
        LANG: 'C.UTF-8',
        ...(options.env ?? {}),
        WASLA_RUN_ID: runId,
        WASLA_CAPABILITY: capability,
      };

      let launch: { argv: string[]; env: Record<string, string>; cwd?: string } = { argv, env, cwd: entry.cwd ?? snapshotDir };
      if (options.launcher) {
        const wrapped = options.launcher({ argv, snapshot, snapshotDir, cwd: entry.cwd, isolation, env });
        if ('refuse' in wrapped) {
          rmSync(snapshotDir, { recursive: true, force: true });
          return { ok: false, detail: `isolation not enforceable: ${wrapped.refuse}; not executed`, measuredDigest: before, durationMs: 0 };
        }
        launch = wrapped;
      }

      const child = spawn(launch.argv[0]!, launch.argv.slice(1), {
        cwd: launch.cwd,
        env: launch.env,
        stdio: ['pipe', 'pipe', 'pipe'],
        detached: true,
      });

      let stdout = '';
      let stderr = '';
      let killedFor = '';
      let settled = false;

      const kill = (reason: string): void => {
        if (killedFor) return;
        killedFor = reason;
        killGroup(child.pid, 'SIGTERM');
        setTimeout(() => killGroup(child.pid, 'SIGKILL'), graceMs).unref();
      };

      const timer = setTimeout(() => kill('timeout'), Math.max(1, timeoutMs));
      const onAbort = (): void => kill('cancelled');
      signal?.addEventListener('abort', onAbort, { once: true });

      // Counted in bytes, not UTF-16 code units: the cap is a memory bound, and
      // a multi-byte payload must not get through at up to 3x the limit.
      const outChunks: Buffer[] = [];
      let outBytes = 0;
      child.stdout.on('data', (chunk: Buffer) => {
        if (killedFor) return;
        if (outBytes + chunk.length > maxOutputBytes) {
          kill('output-limit');
          return;
        }
        outBytes += chunk.length;
        outChunks.push(chunk);
      });
      child.stderr.setEncoding('utf8');
      child.stderr.on('data', (chunk: string) => {
        if (stderr.length < 8_000) stderr += chunk.slice(0, 8_000 - stderr.length);
      });

      child.stdin.on('error', () => {
        /* the child may exit before reading; the exit code decides */
      });
      child.stdin.end(JSON.stringify(input ?? null));

      const exit = await new Promise<{ code: number | null; signal: NodeJS.Signals | null }>((resolve) => {
        child.once('error', () => resolve({ code: null, signal: null }));
        child.once('close', (code, signal) => resolve({ code, signal }));
      });
      settled = true;
      clearTimeout(timer);
      signal?.removeEventListener('abort', onAbort);
      stdout = Buffer.concat(outChunks).toString('utf8');
      // Ensure nothing survives a normal exit either.
      killGroup(child.pid, 'SIGKILL');

      const durationMs = Date.now() - started;
      const measuredDigest = sha256File(snapshot);
      rmSync(snapshotDir, { recursive: true, force: true });

      if (killedFor === 'timeout') {
        return { ok: false, detail: `killed after ${timeoutMs}ms`, measuredDigest, durationMs };
      }
      if (killedFor === 'cancelled') {
        return { ok: false, detail: 'cancelled', measuredDigest, durationMs };
      }
      if (measuredDigest !== expectedDigest) {
        return { ok: false, detail: `artifact changed during the run (${measuredDigest || 'unreadable'})`, measuredDigest, durationMs };
      }
      if (killedFor === 'output-limit') {
        return { ok: false, detail: `stdout exceeded ${maxOutputBytes} bytes`, measuredDigest, durationMs };
      }
      if (exit.code !== 0) {
        return {
          ok: false,
          detail: `exit ${exit.code ?? exit.signal}: ${stderr.trim().slice(0, 300) || 'no stderr'}`,
          measuredDigest,
          durationMs,
        };
      }
      if (!settled) {
        return { ok: false, detail: 'runner did not settle', measuredDigest, durationMs };
      }

      let output: unknown;
      try {
        output = stdout.trim() ? JSON.parse(stdout) : null;
      } catch {
        return { ok: false, detail: 'stdout is not JSON', measuredDigest, durationMs };
      }
      return { ok: true, output, detail: 'completed', measuredDigest, durationMs };
    },
  };
}
