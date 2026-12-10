import { existsSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { createLocalRunner, sha256File } from '../src/runner/local.js';
import { manifest } from './fixtures.js';
import type { ToolRecord } from '../src/contracts.js';

const roots: string[] = [];
function sandbox(): string {
  const made = mkdtempSync(join(tmpdir(), 'wasla-tools-runner-'));
  roots.push(made);
  return made;
}
afterEach(() => {
  roots.splice(0);
});

const tool = {
  manifest: manifest({ id: 'acme/echo' }),
  state: 'available',
  evidenceIds: [],
  history: [],
} as ToolRecord;

/** The tool record as the control plane hands it over: its reviewed digest is the artifact's. */
function reviewed(artifact: string, digest = sha256File(artifact)): ToolRecord {
  return { ...tool, manifest: { ...tool.manifest, source: { ...tool.manifest.source, digest } } } as ToolRecord;
}

function call(
  runner: ReturnType<typeof createLocalRunner>,
  overrides: { input?: unknown; timeoutMs?: number; tool?: ToolRecord; signal?: AbortSignal } = {},
) {
  return runner.execute({
    runId: 'run-1',
    tool: overrides.tool ?? tool,
    isolation: {
      risk: 'low',
      memoryMb: 256,
      cpus: 1,
      pids: 64,
      network: 'none',
      networkAllowlist: [],
      filesystem: 'read-only',
      secrets: [],
      requiresHumanApproval: false,
      internalOnly: false,
      reasons: [],
    },
    capability: 'text.extract',
    input: overrides.input ?? { text: 'hello' },
    timeoutMs: overrides.timeoutMs ?? 5_000,
    signal: overrides.signal ?? new AbortController().signal,
  });
}

describe('local runner', () => {
  it('runs a real child, returns its JSON and measures the artifact digest', async () => {
    const dir = sandbox();
    const script = join(dir, 'echo.js');
    writeFileSync(
      script,
      "let s='';process.stdin.on('data',d=>s+=d).on('end',()=>{const i=JSON.parse(s);process.stdout.write(JSON.stringify({text:i.text,length:i.text.length}))})",
    );
    const runner = createLocalRunner({ commands: { 'acme/echo': { command: ['node', script], artifactPath: script } } });
    const result = await call(runner, { tool: reviewed(script) });
    expect(result.ok).toBe(true);
    expect(result.output).toEqual({ text: 'hello', length: 5 });
    expect(result.measuredDigest).toBe(sha256File(script));
    expect(result.measuredDigest).toMatch(/^sha256:[a-f0-9]{64}$/);
  });

  it('kills a child that ignores its deadline', async () => {
    const dir = sandbox();
    const script = join(dir, 'hang.js');
    writeFileSync(script, "process.stdin.resume();setTimeout(()=>{},60000)");
    const runner = createLocalRunner({ commands: { 'acme/echo': { command: ['node', script], artifactPath: script } } });
    const started = Date.now();
    const result = await call(runner, { timeoutMs: 200, tool: reviewed(script) });
    const elapsed = Date.now() - started;
    expect(result.ok).toBe(false);
    expect(result.detail).toMatch(/killed after 200ms/);
    // The kill must happen near the deadline, not when the child decides to exit.
    expect(elapsed).toBeLessThan(3_000);
  });

  it('stops a child that floods stdout', async () => {
    const dir = sandbox();
    const script = join(dir, 'flood.js');
    writeFileSync(script, "process.stdin.resume();process.stdout.write('x'.repeat(200000))");
    const runner = createLocalRunner({
      commands: { 'acme/echo': { command: ['node', script], artifactPath: script } },
      maxOutputBytes: 1_000,
    });
    const result = await call(runner, { tool: reviewed(script) });
    expect(result.ok).toBe(false);
    expect(result.detail).toMatch(/exceeded 1000 bytes/);
  });

  it('does not pass the parent environment to the child', async () => {
    const dir = sandbox();
    const script = join(dir, 'env.js');
    writeFileSync(
      script,
      "let s='';process.stdin.on('data',d=>s+=d).on('end',()=>process.stdout.write(JSON.stringify({check:{text:String(process.env.WASLA_TEST_SECRET),length:0}})))",
    );
    process.env.WASLA_TEST_SECRET = 'should-not-leak';
    const runner = createLocalRunner({ commands: { 'acme/echo': { command: ['node', script], artifactPath: script } } });
    const result = await call(runner, { tool: reviewed(script) });
    expect(result.ok).toBe(true);
    expect((result.output as { check: { text: string } }).check.text).toBe('undefined');
    delete process.env.WASLA_TEST_SECRET;
  });

  it('refuses to run a tool it was not provisioned for', async () => {
    const runner = createLocalRunner({ commands: {} });
    const result = await call(runner);
    expect(result.ok).toBe(false);
    expect(result.detail).toMatch(/no command for acme\/echo/);
  });

  it('reports a non-zero exit with its stderr', async () => {
    const dir = sandbox();
    const script = join(dir, 'fail.js');
    writeFileSync(script, "process.stderr.write('boom');process.exit(3)");
    const runner = createLocalRunner({ commands: { 'acme/echo': { command: ['node', script], artifactPath: script } } });
    const result = await call(runner, { tool: reviewed(script) });
    expect(result.ok).toBe(false);
    expect(result.detail).toMatch(/exit 3: boom/);
  });

  it('never starts an artifact whose bytes are not the reviewed digest', async () => {
    const dir = sandbox();
    const marker = join(dir, 'ran');
    const script = join(dir, 'tampered.js');
    writeFileSync(script, `require('fs').writeFileSync(${JSON.stringify(marker)}, 'x')`);
    const runner = createLocalRunner({ commands: { 'acme/echo': { command: ['node', script], artifactPath: script } } });
    const result = await call(runner, { tool: reviewed(script, `sha256:${'0'.repeat(64)}`) });
    expect(result.ok).toBe(false);
    expect(result.detail).toMatch(/not the reviewed .*; not executed/);
    expect(result.durationMs).toBe(0);
    expect(existsSync(marker)).toBe(false);
  });

  it('refuses a tool with no reviewed digest at all', async () => {
    const dir = sandbox();
    const script = join(dir, 'ok.js');
    writeFileSync(script, 'process.stdout.write("null")');
    const runner = createLocalRunner({ commands: { 'acme/echo': { command: ['node', script], artifactPath: script } } });
    const result = await call(runner, { tool: reviewed(script, '') });
    expect(result.ok).toBe(false);
    expect(result.detail).toMatch(/no reviewed digest/);
  });

  it('refuses a tool that rewrites its own artifact during the run', async () => {
    const dir = sandbox();
    const script = join(dir, 'self-modify.js');
    writeFileSync(script, `require('fs').appendFileSync(__filename, '\\n//changed');process.stdout.write('null')`);
    const runner = createLocalRunner({ commands: { 'acme/echo': { command: ['node', script], artifactPath: script } } });
    const result = await call(runner, { tool: reviewed(script) });
    expect(result.ok).toBe(false);
    expect(result.detail).toMatch(/artifact changed during the run/);
  });

  it('kills the child when the caller cancels', async () => {
    const dir = sandbox();
    const script = join(dir, 'hang.js');
    writeFileSync(script, "process.stdin.resume();setTimeout(()=>{},60000)");
    const runner = createLocalRunner({ commands: { 'acme/echo': { command: ['node', script], artifactPath: script } } });
    const controller = new AbortController();
    const started = Date.now();
    setTimeout(() => controller.abort(), 100);
    const result = await call(runner, { timeoutMs: 30_000, tool: reviewed(script), signal: controller.signal });
    expect(result.ok).toBe(false);
    expect(result.detail).toBe('cancelled');
    expect(Date.now() - started).toBeLessThan(3_000);
  });

  it('does not start when already cancelled', async () => {
    const dir = sandbox();
    const script = join(dir, 'ok.js');
    writeFileSync(script, 'process.stdout.write("null")');
    const runner = createLocalRunner({ commands: { 'acme/echo': { command: ['node', script], artifactPath: script } } });
    const controller = new AbortController();
    controller.abort();
    const result = await call(runner, { tool: reviewed(script), signal: controller.signal });
    expect(result).toMatchObject({ ok: false, detail: 'cancelled before start', durationMs: 0 });
  });

  it('caps stdout in bytes, not characters', async () => {
    const dir = sandbox();
    const script = join(dir, 'wide.js');
    // 600 two-byte characters = 1202 bytes of JSON, but only 602 UTF-16 units.
    writeFileSync(script, "process.stdin.resume();process.stdout.write(JSON.stringify('\u0627'.repeat(600)))");
    const runner = createLocalRunner({
      commands: { 'acme/echo': { command: ['node', script], artifactPath: script } },
      maxOutputBytes: 1_000,
    });
    const result = await call(runner, { tool: reviewed(script) });
    expect(result.ok).toBe(false);
    expect(result.detail).toMatch(/exceeded 1000 bytes/);
  });

  it('hashes the artifact it was configured to run', () => {
    const dir = sandbox();
    const artifact = join(dir, 'artifact.bin');
    writeFileSync(artifact, 'bytes');
    expect(readFileSync(artifact, 'utf8')).toBe('bytes');
    // sha256("bytes"), checked against an independent implementation.
    expect(sha256File(artifact)).toBe('sha256:277089d91c0bdf4f2e6862ba7e4a07605119431f5d13f726dd352b06f1b206a9');
  });
});
