import { request } from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createRunnerServer } from '../src/runner/http.js';
import type { Executor } from '../src/orchestrator.js';

const TOKEN = 'runner-token-0123456789';
const DIGEST = `sha256:${'a'.repeat(64)}`;
const isolation = { risk: 'low', network: 'none', filesystem: 'read-only', secrets: [] };

let seen: Parameters<Executor['execute']>[0] | undefined;
let aborted = false;
const executor: Executor = {
  async execute(input) {
    seen = input;
    if (input.capability === 'slow') {
      await new Promise<void>((resolve) => {
        input.signal.addEventListener('abort', () => {
          aborted = true;
          resolve();
        });
        setTimeout(resolve, 5_000).unref();
      });
    }
    return { ok: true, output: null, detail: 'completed', measuredDigest: DIGEST, durationMs: 1 };
  },
};

const { server } = createRunnerServer({ token: TOKEN, executor, maxTimeoutMs: 10_000 });
let base = '';
beforeAll(async () => {
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});
afterAll(() => new Promise<void>((resolve) => server.close(() => resolve())));

async function post(body: Record<string, unknown>) {
  const response = await fetch(`${base}/v1/execute`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', authorization: `Bearer ${TOKEN}` },
    body: JSON.stringify(body),
  });
  return { status: response.status, body: (await response.json()) as Record<string, unknown> };
}

const valid = { runId: 'r1', toolId: 'acme/echo', capability: 'text.extract', input: {}, isolation, timeoutMs: 1_000, expectedDigest: DIGEST };

describe('runner HTTP endpoint', () => {
  it('forwards the reviewed digest to the executor as the tool digest', async () => {
    const r = await post(valid);
    expect(r.status).toBe(200);
    expect(seen?.tool.manifest.source.digest).toBe(DIGEST);
  });

  it('refuses a request without a well-formed expectedDigest', async () => {
    for (const expectedDigest of [undefined, '', 'sha256:xyz', 'md5:' + 'a'.repeat(32)]) {
      const r = await post({ ...valid, expectedDigest });
      expect(r.status).toBe(400);
      expect(String(r.body.message)).toMatch(/expectedDigest/);
    }
  });

  it('refuses a timeout above the runner limit instead of clamping it', async () => {
    const r = await post({ ...valid, timeoutMs: 10_001 });
    expect(r.status).toBe(400);
    expect(String(r.body.message)).toMatch(/exceeds the runner limit of 10000/);
    expect((await post({ ...valid, timeoutMs: Number.POSITIVE_INFINITY })).status).toBe(400);
  });

  it('refuses an unauthenticated caller before reading the body', async () => {
    const response = await fetch(`${base}/v1/execute`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(valid) });
    expect(response.status).toBe(401);
  });

  it('cancels the run when the caller disconnects', async () => {
    aborted = false;
    const url = new URL(`${base}/v1/execute`);
    await new Promise<void>((resolve) => {
      const req = request(
        { host: url.hostname, port: url.port, path: url.pathname, method: 'POST', headers: { 'content-type': 'application/json', authorization: `Bearer ${TOKEN}` } },
        () => resolve(),
      );
      req.on('error', () => resolve());
      req.end(JSON.stringify({ ...valid, capability: 'slow', timeoutMs: 5_000 }));
      setTimeout(() => {
        req.destroy();
        resolve();
      }, 200);
    });
    const deadline = Date.now() + 2_000;
    while (!aborted && Date.now() < deadline) await new Promise((r) => setTimeout(r, 20));
    expect(aborted).toBe(true);
  });
});
