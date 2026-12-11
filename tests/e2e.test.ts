import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { AddressInfo } from 'node:net';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createToolPlane } from '../src/server.js';
import { createLocalRunner, sha256File } from '../src/runner/local.js';
import { createRunnerServer } from '../src/runner/http.js';
import { manifest, passingScan } from './fixtures.js';
import type { ToolManifest } from '../src/contracts.js';

const ADMIN = 'e2e-admin-token-0123456789';
const RUNNER = 'e2e-runner-token-0123456789';
const ECHO = 'acme/echo';
const HANG = 'acme/hang';

let planeServer: import('node:http').Server;
let runnerServer: import('node:http').Server;
let planeBase = '';
let dir = '';

function closeServer(server: import('node:http').Server): Promise<void> {
  return new Promise((resolve) => server.close(() => resolve()));
}

async function call(path: string, init: RequestInit = {}) {
  const response = await fetch(`${planeBase}${path}`, {
    ...init,
    headers: { 'content-type': 'application/json', authorization: `Bearer ${ADMIN}`, ...(init.headers ?? {}) },
  });
  return { status: response.status, body: (await response.json()) as Record<string, unknown> };
}

beforeAll(async () => {
  dir = mkdtempSync(join(tmpdir(), 'wasla-tools-e2e-'));
  const echoScript = join(dir, 'echo.js');
  writeFileSync(
    echoScript,
    "let s='';process.stdin.on('data',d=>s+=d).on('end',()=>{const i=JSON.parse(s);process.stdout.write(JSON.stringify({text:i.text,length:i.text.length}))})",
  );
  const hangScript = join(dir, 'hang.js');
  writeFileSync(hangScript, "process.stdin.resume();setTimeout(()=>{},60000)");

  const runner = createLocalRunner({
    commands: {
      [ECHO]: { interpreter: process.execPath, artifactPath: echoScript },
      [HANG]: { interpreter: process.execPath, artifactPath: hangScript },
    },
  });
  const runnerApp = createRunnerServer({ token: RUNNER, executor: runner });
  runnerServer = runnerApp.server;
  await new Promise<void>((resolve) => runnerServer.listen(0, '127.0.0.1', resolve));
  const runnerPort = (runnerServer.address() as AddressInfo).port;

  const plane = createToolPlane({
    adminToken: ADMIN,
    runnerToken: RUNNER,
    runnerUrl: `http://127.0.0.1:${runnerPort}`,
    operators: ['ops@example'],
  });
  planeServer = plane.server;
  await new Promise<void>((resolve) => planeServer.listen(0, '127.0.0.1', resolve));
  planeBase = `http://127.0.0.1:${(planeServer.address() as AddressInfo).port}`;

  // Register and promote both tools exactly as an operator would.
  for (const [id, script] of [
    [ECHO, echoScript],
    [HANG, hangScript],
  ] as const) {
    const digest = sha256File(script);
    const item: ToolManifest = manifest({
      id,
      name: id.split('/')[1]!,
      kind: 'cli',
      version: '1.0.0',
      source: { ...manifest().source, url: `https://example.com/${id}.js`, ref: 'v1.0.0', digest },
      ...(id === HANG
        ? {
            capabilities: [
              {
                ...manifest().capabilities[0]!,
                name: 'text.hang',
                input: { type: 'object' as const },
                output: { type: 'object' as const },
              },
            ],
          }
        : {}),
    });
    plane.registry.register(item);
    const source = plane.ledger.append({ kind: 'source-identified', phase: 'verified', subject: id, artifactDigest: digest, issuer: 'adapter' });
    const scan = plane.ledger.append({ kind: 'scan', phase: 'verified', subject: id, artifactDigest: digest, issuer: 'scanner' });
    const install = plane.ledger.append({ kind: 'install', phase: 'verified', subject: id, artifactDigest: digest, issuer: 'pipeline' });
    const health = plane.ledger.append({ kind: 'healthcheck', phase: 'verified', subject: id, artifactDigest: digest, issuer: 'pipeline' });
    plane.registry.transition({ id, to: 'scanning', evidenceId: source.id, actor: 'ops@example' });
    plane.registry.transition({ id, to: 'accepted', evidenceId: scan.id, actor: 'ops@example', scan: passingScan });
    plane.registry.transition({ id, to: 'installed', evidenceId: install.id, actor: 'ops@example' });
    plane.registry.transition({ id, to: 'available', evidenceId: health.id, actor: 'ops@example' });
  }
});

afterAll(async () => {
  await closeServer(planeServer);
  await closeServer(runnerServer);
});

describe('control plane against a real runner', () => {
  it('executes an available tool end to end and records verified evidence', async () => {
    const plan = await call('/v1/plans', {
      method: 'POST',
      body: JSON.stringify({
        id: 'task-e2e',
        goal: 'echo text',
        steps: [{ capability: 'text.extract', input: { text: 'hello' } }],
      }),
    });
    expect(plan.status).toBe(201);
    const planId = (plan.body.plan as { id: string }).id;

    const run = await call(`/v1/plans/${planId}/runs`, { method: 'POST' });
    expect(run.status).toBe(200);
    const record = run.body.run as { status: string; result: unknown };
    expect(record.status).toBe('verified');
    expect(record.result).toEqual({ text: 'hello', length: 5 });

    const audit = await call('/v1/audit');
    expect(audit.body.ok).toBe(true);
    // 4 promotion records × 2 tools + one execution record.
    expect(audit.body.chainLength).toBe(9);
  });

  it('fails a run whose runner process overruns its deadline, and does not hang', async () => {
    const plan = await call('/v1/plans', {
      method: 'POST',
      body: JSON.stringify({
        id: 'task-hang',
        goal: 'hang',
        steps: [{ capability: 'text.hang', input: { text: 'hello' }, timeoutMs: 200 }],
      }),
    });
    expect(plan.status).toBe(201);
    const planBody = plan.body.plan as { id: string; steps: Array<{ toolId: string }> };
    expect(planBody.steps[0]!.toolId).toBe(HANG);

    const started = Date.now();
    const run = await call(`/v1/plans/${planBody.id}/runs`, { method: 'POST' });
    const elapsed = Date.now() - started;
    expect(run.status).toBe(409);
    const record = run.body.run as { status: string; steps: Array<{ attempts: Array<{ outcome: string }> }> };
    expect(record.status).toBe('failed');
    expect(record.steps[0]!.attempts[0]!.outcome).toBe('timeout');
    expect(elapsed).toBeLessThan(4_000);
  });

  it('refuses a request without the bearer token', async () => {
    const response = await fetch(`${planeBase}/v1/tools`);
    expect(response.status).toBe(401);
  });
});
