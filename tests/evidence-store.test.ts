/**
 * Evidence storage (owner directive §12): the WASLA-host destination, the
 * retention configuration, and the two-destination store.
 *
 * The two-destination tests use the real filesystem destination for the
 * WASLA host and a CONTROLLABLE STAND-IN for the WORM destination (an
 * in-memory object map that can be switched down, made to fail N times,
 * made to report a conflict or to lie). The stand-in models only what the
 * store depends on (receipts, reads, health); real Object Lock semantics are
 * tested against a real S3-compatible server in `evidence-store-s3.test.ts`.
 */
import { describe, expect, it } from 'vitest';
import { chmodSync, existsSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  DualEvidenceStore,
  EvidenceStoreError,
  FsEvidenceDestination,
  S3ObjectLockDestination,
  auditSegmentObject,
  evidenceObject,
  evidenceRecordObject,
  evidenceStoreFromEnv,
  retentionFromEnv,
  sha256Digest,
  validateRetention,
  type DestinationHealth,
  type Digest,
  type EvidenceDestination,
  type EvidenceObject,
  type ReadResult,
  type WriteReceipt,
} from '../src/evidence-store/index.js';
import { AuditLog } from '../src/audit.js';
import { EvidenceLedger } from '../src/evidence.js';

const tmp = (name: string) => mkdtempSync(join(tmpdir(), `wasla-ev-${name}-`));
const obj = (text: string): EvidenceObject => evidenceObject(Buffer.from(text), 'evidence-record', 'application/json');
const noSleep = { sleeps: [] as number[] };
const sleep = async (ms: number) => {
  noSleep.sleeps.push(ms);
};

/** In-memory stand-in for the WORM destination. Not Object Lock; see the file header. */
class StandInWorm implements EvidenceDestination {
  readonly kind = 's3-object-lock' as const;
  readonly objects = new Map<Digest, Buffer>();
  down = false;
  failNext = 0;
  conflictFor = new Set<Digest>();
  lie = false;
  puts = 0;
  constructor(readonly id = 'worm') {}
  credentialScope() {
    return `stand-in:${this.id}`;
  }
  private r(digest: Digest, status: WriteReceipt['status'], error?: string): WriteReceipt {
    return { destination: this.id, kind: this.kind, digest, status, key: `sha256/${digest.slice(7)}`, at: new Date().toISOString(), versionId: 'v1', ...(error ? { error } : {}) };
  }
  async put(o: EvidenceObject): Promise<WriteReceipt> {
    this.puts += 1;
    if (this.down) throw new Error('connect ECONNREFUSED 127.0.0.1:7070');
    if (this.failNext > 0) {
      this.failNext -= 1;
      return this.r(o.digest, 'failed', 'HTTP 503 SlowDown');
    }
    if (this.lie) return { ...this.r(o.digest, 'stored'), digest: sha256Digest(Buffer.from('other')) };
    if (this.conflictFor.has(o.digest)) return this.r(o.digest, 'conflict', 'different bytes under this key');
    if (this.objects.has(o.digest)) return this.r(o.digest, 'already-present');
    this.objects.set(o.digest, Buffer.from(o.bytes));
    return this.r(o.digest, 'stored');
  }
  async read(digest: Digest): Promise<ReadResult> {
    const base = { destination: this.id, kind: this.kind, digest } as const;
    if (this.down) return { ...base, status: 'failed', detail: 'down' };
    const b = this.objects.get(digest);
    if (!b) return { ...base, status: 'missing' };
    return sha256Digest(b) === digest ? { ...base, status: 'intact', bytes: new Uint8Array(b) } : { ...base, status: 'tampered' };
  }
  async health(): Promise<DestinationHealth> {
    return { destination: this.id, kind: this.kind, status: this.down ? 'down' : 'healthy', checkedAt: new Date().toISOString(), checks: [{ name: 'reachable', ok: !this.down }] };
  }
}

function setup(retry = { attempts: 1, baseDelayMs: 200, maxDelayMs: 2000 }) {
  const hostRoot = tmp('host');
  const stateDir = tmp('state');
  const host = new FsEvidenceDestination({ id: 'wasla-host', root: hostRoot });
  const worm = new StandInWorm();
  const store = new DualEvidenceStore({ destinations: [host, worm], stateDir, retry, sleep });
  return { hostRoot, stateDir, host, worm, store };
}

const hostFile = (root: string, digest: Digest) => join(root, 'objects', digest.slice(7, 9), digest.slice(7));

describe('WASLA-host filesystem destination', () => {
  it('stores content-addressed, read-only, and confirms by read-back', async () => {
    const root = tmp('fs');
    const d = new FsEvidenceDestination({ id: 'h', root });
    const o = obj('{"a":1}');
    const r = await d.put(o);
    expect(r.status).toBe('stored');
    const file = hostFile(root, o.digest);
    expect(readFileSync(file, 'utf8')).toBe('{"a":1}');
    expect((await import('node:fs')).statSync(file).mode & 0o777).toBe(0o400);
    expect(readdirSync(join(root, 'tmp'))).toEqual([]);
    expect((await d.read(o.digest)).status).toBe('intact');
  });

  it('a retry is idempotent (already-present), never a second copy', async () => {
    const root = tmp('fs');
    const d = new FsEvidenceDestination({ id: 'h', root });
    const o = obj('x');
    expect((await d.put(o)).status).toBe('stored');
    expect((await d.put(o)).status).toBe('already-present');
    expect(readdirSync(join(root, 'objects', o.digest.slice(7, 9)))).toHaveLength(1);
  });

  it('different bytes under the digest are a conflict and are NOT overwritten', async () => {
    const root = tmp('fs');
    const d = new FsEvidenceDestination({ id: 'h', root });
    const o = obj('original');
    await d.put(o);
    const file = hostFile(root, o.digest);
    chmodSync(file, 0o600);
    writeFileSync(file, 'forged');
    const r = await d.put(o);
    expect(r.status).toBe('conflict');
    expect(readFileSync(file, 'utf8')).toBe('forged');
    expect((await d.read(o.digest)).status).toBe('tampered');
  });

  it('a deleted object reads as missing', async () => {
    const root = tmp('fs');
    const d = new FsEvidenceDestination({ id: 'h', root });
    const o = obj('gone');
    await d.put(o);
    rmSync(hostFile(root, o.digest));
    expect((await d.read(o.digest)).status).toBe('missing');
  });

  it('refuses an object whose digest does not match its bytes', async () => {
    const d = new FsEvidenceDestination({ id: 'h', root: tmp('fs') });
    await expect(d.put({ ...obj('a'), bytes: Buffer.from('b') })).rejects.toMatchObject({ code: 'INVALID_OBJECT' });
  });

  it('health: healthy on a private root; down when missing or group-writable', async () => {
    const root = tmp('fs');
    chmodSync(root, 0o700);
    const ok = await new FsEvidenceDestination({ id: 'h', root }).health();
    expect(ok.status).toBe('healthy');
    chmodSync(root, 0o770);
    const loose = await new FsEvidenceDestination({ id: 'h', root }).health();
    expect(loose.status).toBe('down');
    expect(loose.checks.find((c) => c.name.includes('group'))?.ok).toBe(false);
    const missing = await new FsEvidenceDestination({ id: 'h', root: join(root, 'nope') }).health();
    expect(missing.status).toBe('down');
  });

  it('a write to an unusable root is `failed`, not thrown and not `stored`', async () => {
    const parent = tmp('fs');
    writeFileSync(join(parent, 'file'), '');
    const d = new FsEvidenceDestination({ id: 'h', root: join(parent, 'file') });
    const r = await d.put(obj('x'));
    expect(r.status).toBe('failed');
    expect(r.error).toMatch(/ENOTDIR|EEXIST|ENOENT/);
  });
});

describe('retention configuration has no default', () => {
  it('absent configuration is refused', () => {
    expect(() => retentionFromEnv({})).toThrow(EvidenceStoreError);
    expect(() => retentionFromEnv({})).toThrow(/no default/);
    expect(() => validateRetention(undefined)).toThrow(/no default/);
  });

  it.each([
    [{ WASLA_EVIDENCE_S3_RETENTION_SOURCE: 'per-object' }],
    [{ WASLA_EVIDENCE_S3_RETENTION_SOURCE: 'per-object', WASLA_EVIDENCE_S3_RETENTION_MODE: 'COMPLIANCE' }],
    [{ WASLA_EVIDENCE_S3_RETENTION_SOURCE: 'per-object', WASLA_EVIDENCE_S3_RETENTION_MODE: 'compliance', WASLA_EVIDENCE_S3_RETENTION_DAYS: '1' }],
    [{ WASLA_EVIDENCE_S3_RETENTION_SOURCE: 'per-object', WASLA_EVIDENCE_S3_RETENTION_MODE: 'GOVERNANCE', WASLA_EVIDENCE_S3_RETENTION_DAYS: '0' }],
    [{ WASLA_EVIDENCE_S3_RETENTION_SOURCE: 'per-object', WASLA_EVIDENCE_S3_RETENTION_MODE: 'GOVERNANCE', WASLA_EVIDENCE_S3_RETENTION_DAYS: '1.5' }],
    [{ WASLA_EVIDENCE_S3_RETENTION_SOURCE: 'forever' }],
  ])('incomplete or malformed retention is refused: %j', (env) => {
    expect(() => retentionFromEnv(env)).toThrow(EvidenceStoreError);
  });

  it('explicit values are taken as given', () => {
    expect(retentionFromEnv({ WASLA_EVIDENCE_S3_RETENTION_SOURCE: 'bucket-default' })).toEqual({ source: 'bucket-default' });
    expect(
      retentionFromEnv({ WASLA_EVIDENCE_S3_RETENTION_SOURCE: 'per-object', WASLA_EVIDENCE_S3_RETENTION_MODE: 'GOVERNANCE', WASLA_EVIDENCE_S3_RETENTION_DAYS: '3' }),
    ).toEqual({ source: 'per-object', mode: 'GOVERNANCE', retainForDays: 3 });
  });

  it('the S3 destination cannot be built without retention', () => {
    expect(
      () =>
        new S3ObjectLockDestination({
          id: 'w',
          endpoint: 'http://127.0.0.1:1',
          region: 'us-east-1',
          bucket: 'bucket',
          credentials: { accessKeyId: 'a', secretAccessKey: 'b' },
          retention: undefined as never,
        }),
    ).toThrow(/no default/);
  });
});

describe('configuration: independent destinations, separate credentials', () => {
  const base = () => ({
    WASLA_EVIDENCE_STATE_DIR: tmp('state'),
    WASLA_EVIDENCE_HOST_ROOT: tmp('host'),
    WASLA_EVIDENCE_S3_ENDPOINT: 'http://127.0.0.1:1',
    WASLA_EVIDENCE_S3_REGION: 'us-east-1',
    WASLA_EVIDENCE_S3_BUCKET: 'evidence-test',
    WASLA_EVIDENCE_S3_ACCESS_KEY_ID: 'test-only',
    WASLA_EVIDENCE_S3_SECRET_ACCESS_KEY: 'test-only',
    WASLA_EVIDENCE_S3_RETENTION_SOURCE: 'bucket-default',
  });

  it('builds both destinations from their own variables', async () => {
    const store = evidenceStoreFromEnv(base());
    const health = await store.health();
    expect(health.map((h) => [h.destination, h.kind])).toEqual([
      ['wasla-host', 'wasla-host'],
      ['worm', 's3-object-lock'],
    ]);
  });

  it.each(Object.keys(base()))('refuses to start without %s', (name) => {
    const env: Record<string, string | undefined> = base();
    delete env[name];
    expect(() => evidenceStoreFromEnv(env)).toThrow(EvidenceStoreError);
  });

  it('refuses a state dir inside the host root', () => {
    const env = base();
    env.WASLA_EVIDENCE_STATE_DIR = join(env.WASLA_EVIDENCE_HOST_ROOT, 'state');
    expect(() => evidenceStoreFromEnv(env)).toThrow(/must not contain each other/);
  });

  it('refuses one destination, duplicate ids, a shared credential scope, or a missing kind', () => {
    const stateDir = tmp('state');
    const root = tmp('host');
    const host = new FsEvidenceDestination({ id: 'a', root });
    expect(() => new DualEvidenceStore({ destinations: [host], stateDir })).toThrow(/at least two/);
    expect(() => new DualEvidenceStore({ destinations: [host, new StandInWorm('a')], stateDir })).toThrow(/duplicate destination id/);
    expect(() => new DualEvidenceStore({ destinations: [host, new FsEvidenceDestination({ id: 'b', root })], stateDir, requiredKinds: ['wasla-host'] })).toThrow(/share one credential scope/);
    expect(() => new DualEvidenceStore({ destinations: [host, new FsEvidenceDestination({ id: 'b', root: tmp('host2') })], stateDir })).toThrow(/no s3-object-lock destination/);
  });
});

describe('two destinations: never one success counted as both', () => {
  it('both acknowledge -> complete; spool cleared', async () => {
    const { store, stateDir } = setup();
    const out = await store.put(obj('both'));
    expect(out).toMatchObject({ complete: true, state: 'complete' });
    expect(out.receipts.map((r) => [r.destination, r.status])).toEqual([
      ['wasla-host', 'stored'],
      ['worm', 'stored'],
    ]);
    expect(readdirSync(join(stateDir, 'spool'))).toEqual([]);
    expect(store.pending()).toEqual([]);
  });

  it('partial failure: host stored, WORM down -> partial, not complete; backlog is per destination', async () => {
    const { store, worm, stateDir } = setup();
    worm.down = true;
    const o = obj('partial');
    const out = await store.put(o);
    expect(out.complete).toBe(false);
    expect(out.state).toBe('partial');
    expect(out.receipts.find((r) => r.destination === 'wasla-host')?.status).toBe('stored');
    expect(out.receipts.find((r) => r.destination === 'worm')).toMatchObject({ status: 'failed', error: expect.stringContaining('ECONNREFUSED') });
    expect(store.pending()).toEqual([{ digest: o.digest, destinations: ['worm'] }]);
    expect(existsSync(join(stateDir, 'spool', o.digest.slice(7)))).toBe(true);
    const health = await store.health();
    expect(health.find((h) => h.destination === 'wasla-host')).toMatchObject({ status: 'healthy', pending: 0 });
    expect(health.find((h) => h.destination === 'worm')).toMatchObject({ status: 'down', pending: 1 });
    expect(health).not.toHaveProperty('ok');
  });

  it('partial failure the other way: host unusable, WORM stored -> partial', async () => {
    const parent = tmp('host');
    writeFileSync(join(parent, 'file'), '');
    const worm = new StandInWorm();
    const store = new DualEvidenceStore({ destinations: [new FsEvidenceDestination({ id: 'wasla-host', root: join(parent, 'file') }), worm], stateDir: tmp('state'), retry: { attempts: 1, baseDelayMs: 1, maxDelayMs: 1 }, sleep });
    const out = await store.put(obj('other way'));
    expect(out.state).toBe('partial');
    expect(out.receipts.map((r) => r.status)).toEqual(['failed', 'stored']);
  });

  it('both down -> failed, bytes kept in the spool', async () => {
    const parent = tmp('host');
    writeFileSync(join(parent, 'file'), '');
    const worm = new StandInWorm();
    worm.down = true;
    const stateDir = tmp('state');
    const store = new DualEvidenceStore({ destinations: [new FsEvidenceDestination({ id: 'wasla-host', root: join(parent, 'file') }), worm], stateDir, retry: { attempts: 1, baseDelayMs: 1, maxDelayMs: 1 }, sleep });
    const o = obj('nowhere');
    const out = await store.put(o);
    expect(out).toMatchObject({ complete: false, state: 'failed' });
    expect(readFileSync(join(stateDir, 'spool', o.digest.slice(7)), 'utf8')).toBe('nowhere');
  });

  it('one destination down, then recovered: retryPending writes only to it, idempotently', async () => {
    const { store, worm, hostRoot } = setup();
    worm.down = true;
    const a = obj('a');
    const b = obj('b');
    await store.put(a);
    await store.put(b);
    expect(store.pending()).toHaveLength(2);
    const stillDown = await store.retryPending();
    expect(stillDown.every((o) => o.state === 'partial')).toBe(true);
    worm.down = false;
    const before = readFileSync(hostFile(hostRoot, a.digest));
    const recovered = await store.retryPending();
    expect(recovered.map((o) => o.state)).toEqual(['complete', 'complete']);
    expect(store.pending()).toEqual([]);
    expect(worm.objects.get(a.digest)?.toString()).toBe('a');
    expect(readFileSync(hostFile(hostRoot, a.digest))).toEqual(before);
    expect(store.receipts(a.digest).map((r) => r.status)).toEqual(['stored', 'stored']);
    // Nothing more to do; a second replay is a no-op.
    expect(await store.retryPending()).toEqual([]);
  });

  it('the backlog survives a restart (journal on disk) and is replayed', async () => {
    const { stateDir, hostRoot, worm } = setup();
    worm.down = true;
    const first = new DualEvidenceStore({ destinations: [new FsEvidenceDestination({ id: 'wasla-host', root: hostRoot }), worm], stateDir, retry: { attempts: 1, baseDelayMs: 1, maxDelayMs: 1 }, sleep });
    const o = obj('survives');
    await first.put(o);
    worm.down = false;
    const second = new DualEvidenceStore({ destinations: [new FsEvidenceDestination({ id: 'wasla-host', root: hostRoot }), worm], stateDir, retry: { attempts: 1, baseDelayMs: 1, maxDelayMs: 1 }, sleep });
    expect(second.pending()).toEqual([{ digest: o.digest, destinations: ['worm'] }]);
    const [out] = await second.retryPending();
    expect(out).toMatchObject({ complete: true });
  });

  it('transient failures are retried with bounded backoff inside one call', async () => {
    noSleep.sleeps = [];
    const { store, worm } = setup({ attempts: 3, baseDelayMs: 200, maxDelayMs: 300 });
    worm.failNext = 2;
    const out = await store.put(obj('flaky'));
    expect(out.state).toBe('complete');
    expect(worm.puts).toBe(3);
    expect(noSleep.sleeps).toEqual([200, 300]);
  });

  it('a conflict is reported, never retried, never counted as stored', async () => {
    const { store, worm } = setup({ attempts: 3, baseDelayMs: 1, maxDelayMs: 1 });
    const o = obj('contested');
    worm.conflictFor.add(o.digest);
    const out = await store.put(o);
    expect(out).toMatchObject({ complete: false, state: 'conflict' });
    expect(worm.puts).toBe(1);
    expect(store.pending()).toEqual([]);
    expect(store.conflicts()).toEqual([expect.objectContaining({ destination: 'worm', digest: o.digest, status: 'conflict' })]);
    expect((await store.health()).find((h) => h.destination === 'worm')?.conflicts).toBe(1);
    expect(await store.retryPending()).toEqual([]);
    expect(worm.puts).toBe(1);
  });

  it('a receipt for another digest is treated as a conflict, not as an acknowledgement', async () => {
    const { store, worm } = setup();
    worm.lie = true;
    const out = await store.put(obj('liar'));
    expect(out.state).toBe('conflict');
    expect(out.receipts[1]).toMatchObject({ status: 'conflict', error: expect.stringContaining('answered for') });
  });

  it('conflicting reads: host copy tampered, WORM intact -> disagree; audit names the destination', async () => {
    const { store, hostRoot } = setup();
    const o = obj('evidence');
    await store.put(o);
    expect((await store.verify(o.digest)).agreement).toBe('agree');
    const file = hostFile(hostRoot, o.digest);
    chmodSync(file, 0o600);
    writeFileSync(file, 'edited');
    const v = await store.verify(o.digest);
    expect(v.agreement).toBe('disagree');
    expect(v.results.map((r) => [r.destination, r.status])).toEqual([
      ['wasla-host', 'tampered'],
      ['worm', 'intact'],
    ]);
    const audit = await store.audit();
    expect(audit.checked).toBe(2);
    expect(audit.findings).toEqual([expect.objectContaining({ destination: 'wasla-host', status: 'tampered' })]);
  });

  it('an unauthorized delete on the host is detected by audit()', async () => {
    const { store, hostRoot } = setup();
    const o = obj('deleted later');
    await store.put(o);
    rmSync(hostFile(hostRoot, o.digest));
    const audit = await store.audit();
    expect(audit.findings).toEqual([expect.objectContaining({ destination: 'wasla-host', status: 'missing' })]);
  });

  it('a lost spool copy is recovered from a destination that holds it intact', async () => {
    const { store, worm, stateDir } = setup();
    worm.down = true;
    const o = obj('spool lost');
    await store.put(o);
    rmSync(join(stateDir, 'spool', o.digest.slice(7)));
    worm.down = false;
    const [out] = await store.retryPending();
    expect(out?.state).toBe('complete');
    expect(worm.objects.get(o.digest)?.toString()).toBe('spool lost');
  });

  it('a tampered journal refuses to load', async () => {
    const { store, stateDir, hostRoot, worm } = setup();
    await store.put(obj('j'));
    const file = join(stateDir, 'journal.jsonl');
    const lines = readFileSync(file, 'utf8').trimEnd().split('\n');
    const edited = JSON.parse(lines[1]!);
    edited.body.receipt.status = 'stored';
    edited.body.receipt.destination = 'worm';
    lines[1] = JSON.stringify(edited);
    writeFileSync(file, `${lines.join('\n')}\n`);
    expect(() => new DualEvidenceStore({ destinations: [new FsEvidenceDestination({ id: 'wasla-host', root: hostRoot }), worm], stateDir })).toThrow(/journal chain broken/);
  });

  it('health of a destination that throws is reported down for that destination only', async () => {
    const { store, worm } = setup();
    worm.health = async () => {
      throw new Error('boom');
    };
    const h = await store.health();
    expect(h.map((x) => x.status)).toEqual(['healthy', 'down']);
  });
});

describe('objects the plane stores', () => {
  it('an evidence record and an audit segment are deterministic, content-addressed objects', () => {
    const ledger = new EvidenceLedger();
    const rec = ledger.append({ kind: 'scan', phase: 'verified', subject: 't', artifactDigest: 'sha256:aa', issuer: 'x', at: '2026-12-16T00:00:00.000Z' });
    expect(evidenceRecordObject(rec).digest).toBe(evidenceRecordObject(structuredClone(rec)).digest);
    const log = new AuditLog({ now: () => new Date('2026-12-16T00:00:00Z') });
    log.append({ action: 'tool.registered', outcome: 'accepted', actor: { kind: 'system' }, subject: 'a' });
    log.append({ action: 'tool.registered', outcome: 'accepted', actor: { kind: 'system' }, subject: 'b' });
    const seg = auditSegmentObject(log.list());
    expect(seg.class).toBe('audit-segment');
    expect(Buffer.from(seg.bytes).toString('utf8')).toContain(log.head());
    expect(() => auditSegmentObject([log.list()[1]!])).not.toThrow();
    expect(() => auditSegmentObject([log.list()[1]!, log.list()[0]!])).toThrow(/not contiguous/);
    expect(() => auditSegmentObject([])).toThrow();
  });
});
