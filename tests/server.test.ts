import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import type { AddressInfo } from 'node:net';
import { createToolPlane } from '../src/server.js';
import { DIGEST, manifest } from './fixtures.js';

let base = '';
let close: () => Promise<void>;

beforeAll(async () => {
  const { server } = createToolPlane({});
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const address = server.address() as AddressInfo;
  base = `http://127.0.0.1:${address.port}`;
  close = () => new Promise((resolve) => server.close(() => resolve()));
});

afterAll(async () => {
  await close();
});

async function call(path: string, init?: RequestInit) {
  const response = await fetch(`${base}${path}`, {
    ...init,
    headers: { 'content-type': 'application/json', ...(init?.headers ?? {}) },
  });
  return { status: response.status, body: (await response.json()) as Record<string, unknown> };
}

describe('tool plane http surface', () => {
  it('reports health and supported kinds', async () => {
    const { status, body } = await call('/healthz');
    expect(status).toBe(200);
    expect(body.kinds).toHaveLength(8);
  });

  it('registers a tool and returns its install plan and isolation profile', async () => {
    const { status, body } = await call('/v1/tools', { method: 'POST', body: JSON.stringify(manifest()) });
    expect(status).toBe(201);
    expect(body.state).toBe('discovered');
    expect((body.installPlan as { steps: unknown[] }).steps.length).toBeGreaterThan(0);
    // No scan report yet: unverified, therefore medium — never "low" by default.
    expect((body.isolation as { risk: string }).risk).toBe('medium');
  });

  it('refuses a plan for a capability with no available tool', async () => {
    const { status, body } = await call('/v1/plans', {
      method: 'POST',
      body: JSON.stringify({ id: 't', goal: 'x', steps: [{ capability: 'text.extract', input: { text: 'a' } }] }),
    });
    expect(status).toBe(201);
    const plan = body.plan as { refusals: Array<{ reason: string }> };
    expect(plan.refusals[0]!.reason).toMatch(/declared by acme\/extractor:discovered/);
  });

  it('lists tools with discrepancies surfaced', async () => {
    const { status, body } = await call('/v1/tools');
    expect(status).toBe(200);
    expect(body.count).toBe(1);
    expect(Array.isArray(body.discrepancies)).toBe(true);
  });

  it('accepts evidence and keeps the chain verifiable', async () => {
    const evidence = await call('/v1/evidence', {
      method: 'POST',
      body: JSON.stringify({ kind: 'source-identified', phase: 'verified', subject: 'acme/extractor', artifactDigest: DIGEST, issuer: 'adapter' }),
    });
    expect(evidence.status).toBe(201);
    const audit = await call('/v1/audit');
    expect(audit.status).toBe(200);
    expect(audit.body.ok).toBe(true);
    expect(audit.body.chainLength).toBe(1);
  });

  it('404s an unknown tool', async () => {
    const { status } = await call('/v1/tools/nope/transition', {
      method: 'POST',
      body: JSON.stringify({ to: 'scanning', evidenceId: 'ev-1', actor: 'test' }),
    });
    expect(status).toBe(404);
  });
});
