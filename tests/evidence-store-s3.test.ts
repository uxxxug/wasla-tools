/**
 * The S3 Object Lock destination against a REAL S3-compatible server with
 * Object Lock (Versity Gateway, pinned by digest, started by
 * `scripts/s3-objectlock-local.sh`). No paid service and no real credentials:
 * the root key pair is random per start; the writer key pair is random per run.
 *
 * Skips when `WASLA_S3_TEST_ENDPOINT` is unset; `WASLA_REQUIRE_S3=1` (the CI
 * job) turns that into a failure, so the job meant to prove WORM cannot pass
 * by skipping.
 */
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { execFileSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  DualEvidenceStore,
  FsEvidenceDestination,
  S3ObjectLockDestination,
  evidenceObject,
  ledgerRecordsFromObjects,
  type RetentionConfig,
} from '../src/evidence-store/index.js';
import { createToolPlane } from '../src/server.js';
import { EvidenceLedger } from '../src/evidence.js';
import { sha256Hex, signV4 } from '../src/evidence-store/sigv4.js';
import { objectLockConfig, rawS3 } from './evidence-store-s3-client.js';

const env = process.env;
const ENDPOINT = env.WASLA_S3_TEST_ENDPOINT;
const REQUIRE = env.WASLA_REQUIRE_S3 === '1';
const SCRIPT = join(import.meta.dirname, '..', 'scripts', 's3-objectlock-local.sh');

describe.runIf(REQUIRE && !ENDPOINT)('S3 Object Lock server required', () => {
  it('WASLA_REQUIRE_S3=1 but WASLA_S3_TEST_ENDPOINT is not set', () => {
    expect(ENDPOINT, 'start scripts/s3-objectlock-local.sh and export its output').toBeDefined();
  });
});

describe.runIf(!!ENDPOINT)('S3 Object Lock destination (real S3-compatible server)', () => {
  const root = { accessKeyId: env.WASLA_S3_TEST_ROOT_ACCESS_KEY_ID ?? '', secretAccessKey: env.WASLA_S3_TEST_ROOT_SECRET_ACCESS_KEY ?? '' };
  const writer = { accessKeyId: `writer${randomBytes(6).toString('hex')}`, secretAccessKey: randomBytes(20).toString('hex') };
  const admin = rawS3(ENDPOINT!, root);
  const run = randomBytes(4).toString('hex');
  const lockBucket = `ev-lock-${run}`;
  const plainBucket = `ev-plain-${run}`;
  const defaultBucket = `ev-default-${run}`;
  const perObject: RetentionConfig = { source: 'per-object', mode: 'COMPLIANCE', retainForDays: 1 }; // test value, not a policy
  const dest = (bucket: string, retention: RetentionConfig = perObject, credentials = writer) =>
    new S3ObjectLockDestination({ id: 'worm', endpoint: ENDPOINT!, region: 'us-east-1', bucket, credentials, retention, prefix: 'wasla/tools/' });
  const versions = async (bucket: string, key: string) => {
    const r = await admin('GET', `/${bucket}`, { versions: '', prefix: key });
    return (r.text.match(/<Version>/g) ?? []).length;
  };

  beforeAll(async () => {
    for (const [bucket, lock] of [[lockBucket, true], [plainBucket, false], [defaultBucket, true]] as const) {
      const r = await admin('PUT', `/${bucket}`, {}, lock ? { 'x-amz-bucket-object-lock-enabled': 'true' } : {});
      expect(r.status, r.text).toBe(200);
    }
    const rule = await admin('PUT', `/${defaultBucket}`, { 'object-lock': '' }, {}, objectLockConfig('GOVERNANCE', 1));
    expect(rule.status, rule.text).toBe(200);
    // A separate, least-privilege writer: no delete, no retention or bucket changes.
    execFileSync(SCRIPT, ['admin', 'create-user', '--access', writer.accessKeyId, '--secret', writer.secretAccessKey, '--role', 'user'], { env, stdio: 'pipe' });
    for (const bucket of [lockBucket, plainBucket, defaultBucket]) {
      // Per-object retention needs s3:PutObjectRetention (S3 requires it for the
      // x-amz-object-lock-* headers on PutObject); bucket-default retention does not.
      const retentionAction = bucket === defaultBucket ? [] : ['s3:PutObjectRetention'];
      const policy = {
        Version: '2012-10-17',
        Statement: [
          {
            Effect: 'Allow',
            Principal: { AWS: [writer.accessKeyId] },
            Action: ['s3:PutObject', 's3:GetObject', 's3:GetObjectVersion', 's3:GetObjectRetention', 's3:GetBucketObjectLockConfiguration', 's3:GetBucketVersioning', ...retentionAction],
            Resource: [`arn:aws:s3:::${bucket}`, `arn:aws:s3:::${bucket}/*`],
          },
        ],
      };
      const r = await admin('PUT', `/${bucket}`, { policy: '' }, { 'content-type': 'application/json' }, JSON.stringify(policy));
      expect(r.status, r.text).toBeLessThan(300);
    }
  }, 60_000);

  afterAll(async () => {
    try {
      execFileSync(SCRIPT, ['up'], { env, stdio: 'pipe' });
    } catch {
      // already up
    }
  });

  it('health: healthy on an Object Lock bucket; down on a bucket without Object Lock', async () => {
    expect((await dest(lockBucket).health()).status).toBe('healthy');
    const plain = await dest(plainBucket).health();
    expect(plain.status).toBe('down');
    expect(plain.checks.find((c) => c.name.includes('Object Lock'))?.ok).toBe(false);
  });

  it('health with bucket-default retention: down without a default rule, healthy with one', async () => {
    expect((await dest(lockBucket, { source: 'bucket-default' }).health()).status).toBe('down');
    expect((await dest(defaultBucket, { source: 'bucket-default' }).health()).status).toBe('healthy');
  });

  it('stores with COMPLIANCE retention read back from the server; a retry is the same single version', async () => {
    const d = dest(lockBucket);
    const o = evidenceObject(Buffer.from(`record ${run} 1`), 'evidence-record', 'application/json');
    const r = await d.put(o);
    expect(r.status, r.error).toBe('stored');
    expect(r.versionId).toBeTruthy();
    expect(r.retention?.mode).toBe('COMPLIANCE');
    expect(Date.parse(r.retention!.retainUntil)).toBeGreaterThan(Date.now() + 23 * 3600_000);
    const again = await d.put(o);
    expect(again).toMatchObject({ status: 'already-present', versionId: r.versionId });
    expect(await versions(lockBucket, r.key)).toBe(1);
    const read = await d.read(o.digest, { versionId: r.versionId! });
    expect(read.status).toBe('intact');
    expect(Buffer.from(read.bytes!).toString()).toBe(`record ${run} 1`);
  });

  it('bucket-default retention: no retention headers sent, retention still read back', async () => {
    const r = await dest(defaultBucket, { source: 'bucket-default' }).put(evidenceObject(Buffer.from(`default ${run}`), 'audit-segment'));
    expect(r.status, r.error).toBe('stored');
    expect(r.retention?.mode).toBe('GOVERNANCE');
  });

  it('refuses to call a write stored on a bucket without Object Lock', async () => {
    const r = await dest(plainBucket).put(evidenceObject(Buffer.from(`plain ${run}`), 'artifact'));
    expect(r.status).not.toBe('stored');
    expect(r.status).toBe('failed');
  });

  it('a write the server accepted but did not lock is not `stored` (bucket-default retention, bucket has no rule)', async () => {
    const r = await dest(lockBucket, { source: 'bucket-default' }).put(evidenceObject(Buffer.from(`unlocked ${run}`), 'evidence-record'));
    expect(r.status).toBe('failed');
    expect(r.error).toMatch(/no Object Lock retention/);
    expect(r.versionId).toBeTruthy();
    // A retry does not launder it into `already-present`: right bytes, no retention -> conflict.
    const again = await dest(lockBucket, { source: 'bucket-default' }).put(evidenceObject(Buffer.from(`unlocked ${run}`), 'evidence-record'));
    expect(again.status).toBe('conflict');
  });

  it('WORM: the locked version cannot be deleted or have its retention shortened, even by the bucket owner', async () => {
    const d = dest(lockBucket);
    const r = await d.put(evidenceObject(Buffer.from(`worm ${run}`), 'evidence-record'));
    const path = `/${lockBucket}/${r.key}`;
    const del = await admin('DELETE', path, { versionId: r.versionId! });
    expect(del.status).toBe(403);
    const bypass = await admin('DELETE', path, { versionId: r.versionId! }, { 'x-amz-bypass-governance-retention': 'true' });
    expect(bypass.status).toBe(403);
    const shorten = await admin('PUT', path, { retention: '', versionId: r.versionId! }, {}, `<Retention><Mode>GOVERNANCE</Mode><RetainUntilDate>${new Date(Date.now() + 60_000).toISOString()}</RetainUntilDate></Retention>`);
    expect(shorten.status).toBe(403);
    expect((await d.read(r.digest, { versionId: r.versionId! })).status).toBe('intact');
  });

  it('separate permissions: the writer key cannot delete (not even a delete marker), shorten retention or change the bucket', async () => {
    const d = dest(lockBucket);
    const r = await d.put(evidenceObject(Buffer.from(`writer ${run}`), 'evidence-record'));
    expect(r.status, r.error).toBe('stored');
    const asWriter = rawS3(ENDPOINT!, writer);
    const path = `/${lockBucket}/${r.key}`;
    expect((await asWriter('DELETE', path)).status).toBe(403);
    expect((await asWriter('DELETE', path, { versionId: r.versionId! })).status).toBe(403);
    const shorter = `<Retention><Mode>COMPLIANCE</Mode><RetainUntilDate>${new Date(Date.now() + 60_000).toISOString()}</RetainUntilDate></Retention>`;
    expect((await asWriter('PUT', path, { retention: '', versionId: r.versionId! }, {}, shorter)).status).toBe(403);
    expect((await asWriter('PUT', `/${lockBucket}`, { 'object-lock': '' }, {}, objectLockConfig('GOVERNANCE', 1))).status).toBe(403);
    expect((await asWriter('PUT', `/${lockBucket}`, { policy: '' }, { 'content-type': 'application/json' }, '{}')).status).toBe(403);
    expect(d.credentialScope()).not.toBe(dest(lockBucket, perObject, root).credentialScope());
  });

  it('bucket-default writer has no retention permission at all', async () => {
    const d = dest(defaultBucket, { source: 'bucket-default' });
    const r = await d.put(evidenceObject(Buffer.from(`default-writer ${run}`), 'evidence-record'));
    expect(r.status, r.error).toBe('stored');
    const asWriter = rawS3(ENDPOINT!, writer);
    const longer = `<Retention><Mode>GOVERNANCE</Mode><RetainUntilDate>${new Date(Date.now() + 9e9).toISOString()}</RetainUntilDate></Retention>`;
    expect((await asWriter('PUT', `/${defaultBucket}/${r.key}`, { retention: '', versionId: r.versionId! }, {}, longer)).status).toBe(403);
    expect((await asWriter('DELETE', `/${defaultBucket}/${r.key}`)).status).toBe(403);
  });

  it('a delete marker (by a principal allowed to delete) is detected as hidden; the locked version stays readable', async () => {
    const d = dest(lockBucket);
    const hostRoot = mkdtempSync(join(tmpdir(), 'wasla-ev-s3host-'));
    const store = new DualEvidenceStore({ destinations: [new FsEvidenceDestination({ id: 'wasla-host', root: hostRoot }), d], stateDir: mkdtempSync(join(tmpdir(), 'wasla-ev-s3state-')) });
    const o = evidenceObject(Buffer.from(`marker ${run}`), 'evidence-record');
    const out = await store.put(o);
    expect(out.state).toBe('complete');
    const r = out.receipts[1]!;
    const marker = await admin('DELETE', `/${lockBucket}/${r.key}`);
    expect(marker.status).toBe(204);
    expect(marker.headers.get('x-amz-delete-marker')).toBe('true');
    expect((await d.read(o.digest)).status).toBe('hidden');
    expect((await d.read(o.digest, { versionId: r.versionId! })).status).toBe('intact');
    const audit = await store.audit();
    expect(audit.findings).toEqual([expect.objectContaining({ destination: 'worm', status: 'hidden' })]);
  });

  it('different bytes already under the digest key are a conflict; nothing is overwritten', async () => {
    const d = dest(lockBucket);
    const o = evidenceObject(Buffer.from(`genuine ${run}`), 'evidence-record');
    const key = `wasla/tools/sha256/${o.digest.slice(7)}`;
    const forged = await admin('PUT', `/${lockBucket}/${key}`, {}, {}, 'forged');
    expect(forged.status).toBe(200);
    const r = await d.put(o);
    expect(r.status).toBe('conflict');
    expect(await versions(lockBucket, key)).toBe(1);
    expect((await d.read(o.digest)).status).toBe('tampered');
  });

  it('integrity in transit: the server rejects a body that does not match the signed sha256', async () => {
    const url = new URL(`/${lockBucket}/wasla/tools/integrity-${run}`, ENDPOINT!);
    const body = Buffer.from('actual bytes');
    const headers = signV4({ method: 'PUT', url, headers: {}, payloadSha256Hex: sha256Hex('other bytes'), region: 'us-east-1', credentials: writer, now: new Date() });
    const res = await fetch(url, { method: 'PUT', headers, body });
    expect(res.status).toBeGreaterThanOrEqual(400);
    expect(res.status).toBeLessThan(500);
  });

  it('outage: WORM down -> partial (host stored, WORM failed); recovered -> retryPending completes, one version only', async () => {
    const d = new S3ObjectLockDestination({ id: 'worm', endpoint: ENDPOINT!, region: 'us-east-1', bucket: lockBucket, credentials: writer, retention: perObject, prefix: 'wasla/tools/', requestTimeoutMs: 2000 });
    const hostRoot = mkdtempSync(join(tmpdir(), 'wasla-ev-s3host-'));
    const store = new DualEvidenceStore({ destinations: [new FsEvidenceDestination({ id: 'wasla-host', root: hostRoot }), d], stateDir: mkdtempSync(join(tmpdir(), 'wasla-ev-s3state-')), retry: { attempts: 2, baseDelayMs: 50, maxDelayMs: 50 } });
    const o = evidenceObject(Buffer.from(`outage ${run}`), 'audit-segment');
    execFileSync(SCRIPT, ['down'], { env, stdio: 'pipe' });
    try {
      const out = await store.put(o);
      expect(out.state).toBe('partial');
      expect(out.complete).toBe(false);
      expect(out.receipts.map((r) => [r.destination, r.status])).toEqual([
        ['wasla-host', 'stored'],
        ['worm', 'failed'],
      ]);
      const health = await store.health();
      expect(health.map((h) => [h.destination, h.status, h.pending])).toEqual([
        ['wasla-host', 'healthy', 0],
        ['worm', 'down', 1],
      ]);
    } finally {
      execFileSync(SCRIPT, ['up'], { env, stdio: 'pipe' });
    }
    const [recovered] = await store.retryPending();
    expect(recovered?.state).toBe('complete');
    expect(recovered?.receipts[1]).toMatchObject({ status: 'stored', retention: { mode: 'COMPLIANCE' } });
    expect(await versions(lockBucket, recovered!.receipts[1]!.key)).toBe(1);
    expect((await store.health()).map((h) => [h.status, h.pending])).toEqual([
      ['healthy', 0],
      ['healthy', 0],
    ]);
  }, 60_000);

  it('end to end: the plane replicates its ledger and audit chain to the locked bucket; anchors verify; the ledger restores from WORM alone', async () => {
    const d = dest(lockBucket);
    const hostRoot = mkdtempSync(join(tmpdir(), 'wasla-ev-e2e-host-'));
    const store = new DualEvidenceStore({ destinations: [new FsEvidenceDestination({ id: 'wasla-host', root: hostRoot }), d], stateDir: mkdtempSync(join(tmpdir(), 'wasla-ev-e2e-state-')), retry: { attempts: 2, baseDelayMs: 50, maxDelayMs: 50 } });
    const plane = createToolPlane({ adminToken: 'e2e-admin-token-0123456789', executor: { execute: async () => ({}) } as never, evidenceStore: store, evidenceReplication: { autoStart: false, auditEvery: 1 } });
    for (const n of [1, 2, 3]) {
      const prepared = plane.ledger.append({ kind: 'operator', phase: 'verified', subject: `tool-${run}-${n}`, artifactDigest: null, issuer: 'ops', payload: { n } });
      plane.audit.append({ action: 'evidence.posted', outcome: 'accepted', actor: { kind: 'admin-token' }, subject: prepared.subject, detail: { evidenceId: prepared.id } });
    }
    const tick = await plane.replicator!.tick();
    expect(tick, JSON.stringify(tick)).toMatchObject({ ok: true, replicated: 3, anchored: { from: 1, to: 3 } });
    for (const o of store.objects()) {
      const [, worm] = store.receipts(o.digest);
      expect(worm).toMatchObject({ status: 'stored', retention: { mode: 'COMPLIANCE' } });
      // the writer key used by the plane cannot remove what it wrote
      expect((await rawS3(ENDPOINT!, writer)('DELETE', `/${lockBucket}/${worm!.key}`, { versionId: worm!.versionId! })).status).toBe(403);
    }
    const anchors = await plane.replicator!.verifyAuditAnchors();
    expect(anchors).toMatchObject({ segments: 1, entries: 3, mismatches: [], unreadable: [] });
    const fromWorm: Uint8Array[] = [];
    for (const o of store.objects('evidence-record')) {
      const [, worm] = store.receipts(o.digest);
      const read = await d.read(o.digest, { versionId: worm!.versionId! });
      expect(read.status).toBe('intact');
      fromWorm.push(read.bytes!);
    }
    const restored = new EvidenceLedger({ records: ledgerRecordsFromObjects(fromWorm.reverse()) });
    expect(restored.all().map((r) => r.hash)).toEqual(plane.ledger.all().map((r) => r.hash));
    plane.server.close();
  }, 60_000);
});
