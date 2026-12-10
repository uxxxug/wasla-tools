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
import { readFileSync } from 'node:fs';
import type { Executor } from '../orchestrator.js';

export interface RunnerCommand {
  /** argv, never a shell string: no interpolation, no quoting bugs. */
  command: string[];
  /** File whose bytes are the artifact; its digest is reported back. */
  artifactPath: string;
  cwd?: string;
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
}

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

export function createLocalRunner(options: LocalRunnerOptions): Executor {
  const maxOutputBytes = options.maxOutputBytes ?? 1_000_000;
  const graceMs = options.killGraceMs ?? 250;

  return {
    async execute({ runId, tool, capability, input, timeoutMs, signal }) {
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
      const before = sha256File(entry.artifactPath);
      if (!expectedDigest || before !== expectedDigest) {
        return {
          ok: false,
          detail: expectedDigest
            ? `artifact digest ${before || 'unreadable'} is not the reviewed ${expectedDigest}; not executed`
            : 'no reviewed digest for this tool; not executed',
          measuredDigest: before,
          durationMs: 0,
        };
      }

      const env: Record<string, string> = {
        PATH: '/usr/local/bin:/usr/bin:/bin',
        LANG: 'C.UTF-8',
        ...(options.env ?? {}),
        WASLA_RUN_ID: runId,
        WASLA_CAPABILITY: capability,
      };

      const child = spawn(entry.command[0]!, entry.command.slice(1), {
        cwd: entry.cwd,
        env,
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
      const measuredDigest = sha256File(entry.artifactPath);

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
