import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import type { AddressInfo } from 'node:net';
import { createToolPlane } from '../src/server.js';
import { DIGEST, manifest } from './fixtures.js';

const TOKEN = 'test-admin-token-0123456789';
const PIPELINE_TOKEN = 'test-pipeline-token-0123456789';
let base = '';
let close: () => Promise<void>;

beforeAll(async () => {
  const { server } = createToolPlane({
    adminToken: TOKEN,
    operators: ['ops@example'],
    evidenceToken: PIPELINE_TOKEN,
    evidenceIssuers: ['pipeline'],
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const address = server.address() as AddressInfo;
  base = `http://127.0.0.1:${address.port}`;
  close = () => new Promise((resolve) => server.close(() => resolve()));
});

afterAll(async () => {
  await close();
});

async function call(path: string, init: RequestInit = {}, token: string | null = TOKEN) {
  const response = await fetch(`${base}${path}`, {
    ...init,
    headers: {
      'content-type': 'application/json',
      ...(token ? { authorization: `Bearer ${token}` } : {}),
      ...(init.headers ?? {}),
    },
  });
  return { status: response.status, body: (await response.json()) as Record<string, unknown> };
}

describe('tool plane http surface', () => {
  it('reports health publicly and supported kinds', async () => {
    const { status, body } = await call('/healthz', {}, null);
    expect(status).toBe(200);
    expect(body.kinds).toHaveLength(8);
  });

  it('refuses every /v1 route without the bearer token', async () => {
    expect((await call('/v1/tools', {}, null)).status).toBe(401);
    expect((await call('/v1/audit', {}, null)).status).toBe(401);
    expect((await call('/v1/tools', {}, 'wrong-token')).status).toBe(401);
  });

  it('registers a valid tool and returns its install plan and isolation profile', async () => {
    const { status, body } = await call('/v1/tools', { method: 'POST', body: JSON.stringify(manifest()) });
    expect(status).toBe(201);
    expect(body.state).toBe('discovered');
    expect((body.installPlan as { steps: unknown[] }).steps.length).toBeGreaterThan(0);
    // No scan report yet: unverified, therefore medium — never "low" by default.
    expect((body.isolation as { risk: string }).risk).toBe('medium');
  });

  it('refuses an un-ingestable manifest and leaves no record', async () => {
    const before = (await call('/v1/tools')).body.count as number;
    const bad = manifest({ id: 'acme/bad', source: { ...manifest().source, digest: '' } });
    const { status, body } = await call('/v1/tools', { method: 'POST', body: JSON.stringify(bad) });
    expect(status).toBe(422);
    expect(body.error).toBe('INVALID_MANIFEST');
    expect((await call('/v1/tools')).body.count).toBe(before);
  });

  it('refuses machine evidence from an issuer the deployment did not name', async () => {
    const { status, body } = await call(
      '/v1/evidence',
      {
        method: 'POST',
        body: JSON.stringify({
          kind: 'install',
          phase: 'verified',
          subject: 'acme/extractor',
          artifactDigest: DIGEST,
          issuer: 'self',
        }),
      },
      PIPELINE_TOKEN,
    );
    expect(status).toBe(403);
    expect(body.error).toBe('UNTRUSTED_EVIDENCE_ISSUER');
  });

  it('refuses machine evidence posted with the control (admin) token, even for a named issuer', async () => {
    // Separation of duties: the token that registers and promotes tools must
    // not also be able to attest their scan / install / health results.
    for (const kind of ['source-identified', 'scan', 'install', 'healthcheck', 'execution']) {
      const { status, body } = await call('/v1/evidence', {
        method: 'POST',
        body: JSON.stringify({ kind, phase: 'verified', subject: 'acme/extractor', artifactDigest: DIGEST, issuer: 'pipeline' }),
      });
      expect(status, kind).toBe(403);
      expect(body.error, kind).toBe('FORBIDDEN');
    }
  });

  it('accepts machine evidence from the ingestion pipeline credential', async () => {
    const { status } = await call(
      '/v1/evidence',
      {
        method: 'POST',
        body: JSON.stringify({
          kind: 'install',
          phase: 'verified',
          subject: 'acme/extractor',
          artifactDigest: DIGEST,
          issuer: 'pipeline',
        }),
      },
      PIPELINE_TOKEN,
    );
    expect(status).toBe(201);
  });

  it('does not let the pipeline credential read the registry', async () => {
    const { status } = await call('/v1/tools', {}, PIPELINE_TOKEN);
    expect(status).toBe(403);
  });

  it('accepts operator evidence and audits the chain', async () => {
    const evidence = await call('/v1/evidence', {
      method: 'POST',
      body: JSON.stringify({
        kind: 'operator',
        phase: 'verified',
        subject: 'acme/extractor',
        artifactDigest: null,
        issuer: 'ops@example',
      }),
    });
    expect(evidence.status).toBe(201);
    const audit = await call('/v1/audit');
    expect(audit.status).toBe(200);
    expect(audit.body.ok).toBe(true);
    // One machine record from the pipeline test, one operator record here.
    expect(audit.body.chainLength).toBe(2);
  });

  it('refuses an operator transition taken by an unauthorized actor', async () => {
    const evidence = await call('/v1/evidence', {
      method: 'POST',
      body: JSON.stringify({
        kind: 'operator',
        phase: 'verified',
        subject: 'acme/extractor',
        artifactDigest: null,
        issuer: 'ops@example',
      }),
    });
    const id = evidence.body.id as string;
    const { status, body } = await call('/v1/tools/acme%2Fextractor/transition', {
      method: 'POST',
      body: JSON.stringify({ to: 'removed', evidenceId: id, actor: 'intruder' }),
    });
    expect(status).toBe(403);
    expect(body.error).toBe('ACTOR_UNAUTHORIZED');
  });

  it('refuses a non-JSON body and an oversized one', async () => {
    const raw = await fetch(`${base}/v1/plans`, {
      method: 'POST',
      headers: { authorization: `Bearer ${TOKEN}`, 'content-type': 'text/plain' },
      body: 'not json',
    });
    expect(raw.status).toBe(415);

    const huge = await fetch(`${base}/v1/plans`, {
      method: 'POST',
      headers: { authorization: `Bearer ${TOKEN}`, 'content-type': 'application/json' },
      body: JSON.stringify({ id: 'x', goal: 'y', steps: [], padding: 'z'.repeat(300 * 1024) }),
    });
    expect(huge.status).toBe(413);
  });

  it('rate-limits a client after its per-minute budget', async () => {
    const limited = createToolPlane({ adminToken: TOKEN, requestsPerMinute: 3 });
    await new Promise<void>((resolve) => limited.server.listen(0, '127.0.0.1', resolve));
    const port = (limited.server.address() as AddressInfo).port;
    const statuses: number[] = [];
    for (let index = 0; index < 5; index += 1) {
      const response = await fetch(`http://127.0.0.1:${port}/v1/tools`, {
        headers: { authorization: `Bearer ${TOKEN}` },
      });
      statuses.push(response.status);
    }
    await new Promise<void>((resolve) => limited.server.close(() => resolve()));
    expect(statuses).toContain(429);
  });

  it('404s an unknown tool', async () => {
    const { status } = await call('/v1/tools/nope/transition', {
      method: 'POST',
      body: JSON.stringify({ to: 'scanning', evidenceId: 'ev-1', actor: 'test' }),
    });
    expect(status).toBe(404);
  });
});
