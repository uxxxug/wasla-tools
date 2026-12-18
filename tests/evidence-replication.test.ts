/**
 * The evidence store wired into the plane (`replicator.ts` + `server.ts`):
 * background replication of the evidence ledger and the audit chain, the
 * per-destination health route, restart / outage / partial failure, tamper
 * detection (including a local audit log rewritten with a valid chain), and
 * a restore of the ledger from the destination copies with chain checks.
 *
 * The WASLA-host destination is the real filesystem adapter. The WORM
 * destination is an in-memory STAND-IN (not Object Lock): real Object Lock
 * behaviour is tested against a real S3 server in `evidence-store-s3.test.ts`.
 * Passing here does not show that a production provider exists or behaves.
 */
import { describe, expect, it } from 'vitest';
import { chmodSync, mkdtempSync, readdirSync, readFileSync, writeFileSync, appendFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  DualEvidenceStore,
  FsEvidenceDestination,
  EvidenceStoreError,
  evidenceObject,
  ledgerRecordsFromObjects,
  sha256Digest,
  type DestinationHealth,
  type Digest,
  type EvidenceDestination,
  type EvidenceObject,
  type ReadResult,
  type WriteReceipt,
} from '../src/evidence-store/index.js';
import { AuditLog, type AuditEntry } from '../src/audit.js';
import { EvidenceLedger } from '../src/evidence.js';
import { createToolPlane } from '../src/server.js';
import { ADMIN, servers, start, waitFor } from './control-harness.js';

const tmp = (name: string) => mkdtempSync(join(tmpdir(), `wasla-rep-${name}-`));

/** In-memory stand-in for the WORM destination. Not Object Lock; see the file header. */
class StandInWorm implements EvidenceDestination {
  readonly kind = 's3-object-lock' as const;
  readonly objects = new Map<Digest, Buffer>();
  down = false;
  throwOnRead = false;
  puts = 0;
  constructor(readonly id = 'worm') {}
  credentialScope() {
    return `stand-in:${this.id}`;
  }
  private r(digest: Digest, status: WriteReceipt['status']): WriteReceipt {
    return { destination: this.id, kind: this.kind, digest, status, key: `sha256/${digest.slice(7)}`, at: new Date().toISOString(), versionId: 'v1' };
  }
  async put(o: EvidenceObject): Promise<WriteReceipt> {
    this.puts += 1;
    if (this.down) throw new Error('connect ECONNREFUSED 127.0.0.1:7070');
    await new Promise((r) => setTimeout(r, 1));
    if (this.objects.has(o.digest)) return this.r(o.digest, 'already-present');
    this.objects.set(o.digest, Buffer.from(o.bytes));
    return this.r(o.digest, 'stored');
  }
  async read(digest: Digest): Promise<ReadResult> {
    if (this.throwOnRead) throw new Error('socket hang up');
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

function storeAt(dirs: { hostRoot: string; evDir: string }, worm: StandInWorm) {
  const host = new FsEvidenceDestination({ id: 'wasla-host', root: dirs.hostRoot });
  return new DualEvidenceStore({ destinations: [host, worm], stateDir: dirs.evDir, retry: { attempts: 1, baseDelayMs: 1, maxDelayMs: 1 }, sleep: async () => undefined });
}

function dirs() {
  return { stateDir: tmp('plane'), hostRoot: tmp('host'), evDir: tmp('ev') };
}

async function plane(d: ReturnType<typeof dirs>, worm: StandInWorm, extra: Record<string, unknown> = {}) {
  const store = storeAt(d, worm);
  const p = await start({ stateDir: d.stateDir, evidenceStore: store, evidenceReplication: { autoStart: false, auditEvery: 1 }, ...extra });
  return { ...p, store, replicator: p.plane.replicator! };
}

const stop = async () => servers.pop()!();
const postOperator = (p: Awaited<ReturnType<typeof plane>>, subject: string) =>
  p.call('/v1/evidence', { body: { kind: 'operator', phase: 'verified', subject, artifactDigest: null, issuer: 'ops', payload: { note: subject } } });
const findings = (entries: AuditEntry[]) => entries.filter((e) => e.action === 'evidence-store.finding');
const hostFile = (root: string, digest: Digest) => join(root, 'objects', digest.slice(7, 9), digest.slice(7));

describe('evidence store wired into the plane', () => {
  it('a committed evidence record and the audit chain reach both destinations; health is per destination', async () => {
    const d = dirs();
    const worm = new StandInWorm();
    const p = await plane(d, worm);
    expect((await postOperator(p, 'tool-a')).status).toBe(201);
    const tick = await p.replicator.tick();
    expect(tick).toMatchObject({ ok: true, replicated: 1, anchored: { from: 1, to: p.plane.audit.length } });
    const records = p.store.objects('evidence-record');
    expect(records).toHaveLength(1);
    expect(p.store.receipts(records[0]!.digest).map((r) => [r.destination, r.status])).toEqual([
      ['wasla-host', 'stored'],
      ['worm', 'stored'],
    ]);
    const health = await p.call('/v1/evidence-store/health');
    expect(health.status).toBe(200);
    expect(health.body.configured).toBe(true);
    expect(health.body.destinations.map((x: { destination: string; status: string; pending: number }) => [x.destination, x.status, x.pending])).toEqual([
      ['wasla-host', 'healthy', 0],
      ['worm', 'healthy', 0],
    ]);
    const caps = await p.call('/v1/capabilities');
    expect(caps.body.evidenceStore).toMatchObject({ configured: true, optedOut: false, anchoredTo: tick.anchoredTo });
  });

  it('idempotent: a second tick writes nothing new and a repeat put is already-present', async () => {
    const d = dirs();
    const worm = new StandInWorm();
    const p = await plane(d, worm);
    await postOperator(p, 'tool-a');
    await p.replicator.tick();
    const puts = worm.puts;
    const again = await p.replicator.tick();
    expect(again).toMatchObject({ replicated: 0, anchored: null, retried: 0 });
    expect(worm.puts).toBe(puts);
    expect(worm.objects.size).toBe(2); // one record, one audit segment
  });

  it('ticks are single-flight: concurrent calls share one run', async () => {
    const d = dirs();
    const worm = new StandInWorm();
    const p = await plane(d, worm);
    await postOperator(p, 'tool-a');
    const [a, b] = [p.replicator.tick(), p.replicator.tick()];
    expect(a).toBe(b);
    await a;
    expect(worm.puts).toBe(2);
  });

  it('partial failure: WORM down -> host has it, WORM pending, tick not ok; WORM back -> completed by retry, one copy', async () => {
    const d = dirs();
    const worm = new StandInWorm();
    const p = await plane(d, worm);
    worm.down = true;
    await postOperator(p, 'tool-a');
    const t1 = await p.replicator.tick();
    expect(t1.ok).toBe(false);
    const health = (await p.call('/v1/evidence-store/health')).body.destinations as Array<{ destination: string; status: string; pending: number }>;
    expect(health.find((x) => x.destination === 'wasla-host')).toMatchObject({ status: 'healthy', pending: 0 });
    expect(health.find((x) => x.destination === 'worm')).toMatchObject({ status: 'down', pending: 2 });
    worm.down = false;
    const t2 = await p.replicator.tick();
    expect(t2).toMatchObject({ ok: true, retried: 2 });
    expect(p.store.pending()).toEqual([]);
    expect(worm.objects.size).toBe(2);
  });

  it('restart: records committed before any tick, and a WORM backlog, are replicated after a restart; the anchor cursor survives', async () => {
    const d = dirs();
    const worm = new StandInWorm();
    let p = await plane(d, worm);
    await postOperator(p, 'tool-a');
    await p.replicator.tick(); // anchors 1..n
    const anchoredBefore = p.replicator.anchoredTo();
    worm.down = true;
    await postOperator(p, 'tool-b'); // committed locally
    await p.replicator.tick(); // host only
    await postOperator(p, 'tool-c'); // never ticked: crash before replication
    await stop();
    worm.down = false;
    p = await plane(d, worm); // new store instance from the same journal, new plane from the same state
    expect(p.replicator.anchoredTo()).toBeGreaterThan(anchoredBefore); // recovered from the journal labels, not reset to 0
    const t = await p.replicator.tick();
    expect(t.ok).toBe(true);
    expect(p.store.objects('evidence-record')).toHaveLength(3);
    // the outage was a health matter, not a deletion/tamper finding
    expect(findings(p.plane.audit.list({ after: 0, limit: 1000 }))).toEqual([]);
    expect(p.store.pending()).toEqual([]);
    const segments = p.store.objects('audit-segment').map((o) => o.label);
    // contiguous, non-overlapping ranges from 1 to the current length
    let next = 1;
    for (const label of segments) {
      expect(label).toMatchObject({ kind: 'audit-segment', from: next });
      next = (label as { to: number }).to + 1;
    }
    expect(next - 1).toBe(p.replicator.anchoredTo());
  });

  it('hash mismatch on the host copy is a finding, audited once, and the WORM copy is still intact', async () => {
    const d = dirs();
    const worm = new StandInWorm();
    const p = await plane(d, worm);
    await postOperator(p, 'tool-a');
    await p.replicator.tick();
    const digest = p.store.objects('evidence-record')[0]!.digest;
    const file = hostFile(d.hostRoot, digest);
    chmodSync(file, 0o600);
    writeFileSync(file, '{"forged":true}');
    const t = await p.replicator.tick();
    expect(t.audited).toMatchObject({ findings: 1 });
    await p.replicator.tick();
    const audited = findings(p.plane.audit.list({ after: 0, limit: 1000 }));
    expect(audited).toHaveLength(1);
    expect(audited[0]!.detail).toMatchObject({ type: 'destination-finding', destination: 'wasla-host', status: 'tampered', digest });
    expect((await p.store.verify(digest)).agreement).toBe('disagree');
    expect((await p.store.readIntact(digest))!.destination).toBe('worm');
  });

  it('a destination whose read throws is a finding for it, not an aborted audit', async () => {
    const d = dirs();
    const worm = new StandInWorm();
    const p = await plane(d, worm);
    await postOperator(p, 'tool-a');
    await p.replicator.tick();
    worm.throwOnRead = true;
    const audit = await p.store.audit();
    expect(audit.checked).toBe(4);
    expect(audit.findings.every((f) => f.destination === 'worm' && f.status === 'failed')).toBe(true);
    expect(audit.findings).toHaveLength(2);
  });

  it('tamper test: a local audit log rewritten with a valid recomputed chain is caught by the anchors', async () => {
    const d = dirs();
    const worm = new StandInWorm();
    let p = await plane(d, worm);
    await postOperator(p, 'tool-a');
    await postOperator(p, 'tool-b');
    await p.replicator.tick();
    const anchored = p.replicator.anchoredTo();
    const entries = p.plane.audit.list({ after: 0, limit: 1000 });
    await stop();
    // Rewrite: same entries, entry 1's subject changed, every hash recomputed.
    // `AuditLog.verify()` cannot see this — the chain is valid.
    const forgedFile = join(tmp('forged'), 'audit.log');
    const forged = new AuditLog({ file: forgedFile });
    for (const e of entries) forged.append({ action: e.action, outcome: e.outcome, actor: e.actor, subject: e.seq === 1 ? 'someone-else' : e.subject, ...(e.detail ? { detail: e.detail } : {}) });
    expect(forged.verify().ok).toBe(true);
    writeFileSync(join(d.stateDir, 'audit.log'), readFileSync(forgedFile));
    const state = JSON.parse(readFileSync(join(d.stateDir, 'state.json'), 'utf8')) as Record<string, any>;
    if (state.audit) state.audit = { ...state.audit, head: forged.head() };
    writeFileSync(join(d.stateDir, 'state.json'), JSON.stringify(state));
    p = await plane(d, worm);
    expect(p.plane.audit.verify().ok).toBe(true); // locally it looks fine
    const check = await p.replicator.verifyAuditAnchors();
    expect(check.entries).toBe(anchored);
    expect(check.mismatches.length).toBeGreaterThan(0);
    expect(check.mismatches[0]!.seq).toBe(1);
    const t = await p.replicator.tick();
    expect(t.ok).toBe(false);
    expect(findings(p.plane.audit.list({ after: 0, limit: 1000 })).some((e) => (e.detail as { type?: string }).type === 'anchor-mismatch')).toBe(true);
  });

  it('a shortened local audit log is caught by the anchors (entries missing locally)', async () => {
    const d = dirs();
    const worm = new StandInWorm();
    const p = await plane(d, worm);
    await postOperator(p, 'tool-a');
    await p.replicator.tick();
    const fakeShort = { length: 1, list: (o: { after?: number; limit?: number }) => p.plane.audit.list(o).filter((e) => e.seq <= 1) };
    const { EvidenceReplicator } = await import('../src/evidence-store/index.js');
    const r = new EvidenceReplicator({ store: p.store, ledger: p.plane.ledger, audit: fakeShort, report: () => undefined });
    const check = await r.verifyAuditAnchors();
    expect(check.mismatches.map((m) => m.local)).not.toContain(undefined);
    expect(check.mismatches.length).toBe(p.replicator.anchoredTo() - 1);
    expect(check.mismatches.every((m) => m.local === null)).toBe(true);
  });

  it('scheduler: starts with the plane, ticks on its interval, stops when the server closes', async () => {
    const d = dirs();
    const worm = new StandInWorm();
    const store = storeAt(d, worm);
    const p = await start({ stateDir: d.stateDir, evidenceStore: store, evidenceReplication: { intervalMs: 20 } });
    const r = p.plane.replicator!;
    expect(r.status().running).toBe(true);
    await p.call('/v1/evidence', { body: { kind: 'operator', phase: 'verified', subject: 'x', artifactDigest: null, issuer: 'ops', payload: {} } });
    await waitFor(() => store.objects('evidence-record').length === 1 && store.pending().length === 0);
    await stop();
    expect(r.status().running).toBe(false);
  });
});

describe('restore the evidence ledger from the destination copies', () => {
  async function populated() {
    const d = dirs();
    const worm = new StandInWorm();
    const p = await plane(d, worm);
    for (const s of ['a', 'b', 'c', 'd']) await postOperator(p, `tool-${s}`);
    await p.replicator.tick();
    return { d, worm, p };
  }

  it('from the WORM copies alone: same chain, every hash re-verified', async () => {
    const { worm, p } = await populated();
    const bytes = p.store.objects('evidence-record').map((o) => worm.objects.get(o.digest)!);
    // shuffled: order comes from the chain, not from listing order
    const restored = ledgerRecordsFromObjects([...bytes].reverse());
    const ledger = new EvidenceLedger({ records: restored });
    expect(ledger.verify()).toBe(4);
    expect(ledger.all().map((r) => r.hash)).toEqual(p.plane.ledger.all().map((r) => r.hash));
  });

  it('restore drill: the ledger in state.json is lost, rebuilt from the WORM copies, and the plane starts on it', async () => {
    const { d, p } = await populated();
    const original = p.plane.ledger.all().map((r) => r.hash);
    await stop();
    const restored: Uint8Array[] = [];
    for (const o of p.store.objects('evidence-record')) restored.push((await p.store.readIntact(o.digest, 's3-object-lock'))!.bytes);
    const statePath = join(d.stateDir, 'state.json');
    const state = JSON.parse(readFileSync(statePath, 'utf8')) as Record<string, unknown>;
    writeFileSync(statePath, JSON.stringify({ ...state, evidence: [] })); // the loss
    const lost = await plane(d, new StandInWorm('worm'));
    expect(lost.plane.ledger.all()).toHaveLength(0);
    await stop();
    writeFileSync(statePath, JSON.stringify({ ...state, evidence: ledgerRecordsFromObjects(restored) })); // the restore
    const back = await plane(d, new StandInWorm('worm'));
    expect(back.plane.ledger.verify()).toBe(4); // the plane re-verifies the restored chain on load
    expect(back.plane.ledger.all().map((r) => r.hash)).toEqual(original);
  });

  it('a missing record, a forged record or a fork is refused, never restored as whole', async () => {
    const { worm, p } = await populated();
    const bytes = p.store.objects('evidence-record').map((o) => worm.objects.get(o.digest)!);
    expect(() => ledgerRecordsFromObjects([bytes[0]!, bytes[2]!, bytes[3]!])).toThrow(/gap/);
    const forged = JSON.parse(bytes[1]!.toString('utf8'));
    forged.payload = { note: 'rewritten' };
    expect(() => new EvidenceLedger({ records: ledgerRecordsFromObjects([bytes[0]!, Buffer.from(JSON.stringify(forged)), bytes[2]!, bytes[3]!]) })).toThrow(/hash mismatch/);
    const fork = { ...JSON.parse(bytes[1]!.toString('utf8')), id: 'ev-fork' };
    expect(() => ledgerRecordsFromObjects([...bytes, Buffer.from(JSON.stringify(fork))])).toThrow(/forks/);
  });

  it('a tampered host copy does not poison a restore: readIntact prefers and verifies the WORM copy', async () => {
    const { d, p } = await populated();
    const first = p.store.objects('evidence-record')[0]!.digest;
    const file = hostFile(d.hostRoot, first);
    chmodSync(file, 0o600);
    writeFileSync(file, 'garbage');
    const got = await p.store.readIntact(first, 'wasla-host');
    expect(got!.destination).toBe('worm');
    expect(sha256Digest(got!.bytes)).toBe(first);
  });
});

describe('production posture and configuration', () => {
  // Production also needs durable state and an executor that reports its capabilities (tests/production-fail-closed.test.ts).
  const base = { adminToken: ADMIN, production: true, coreIdentity: async () => null, toolAccess: async () => null, stateDir: mkdtempSync(join(tmpdir(), 'plane-')), executor: { execute: async () => ({}), capabilities: async () => ({}) } as never };
  it('production refuses to start without an evidence store unless explicitly opted out', () => {
    expect(() => createToolPlane(base)).toThrow(/requires the evidence store/);
    const p = createToolPlane({ ...base, evidenceStoreOptOut: true });
    expect(p.replicator).toBeNull();
    p.server.close();
  });

  it('the opt-out is reported, not hidden', async () => {
    const p = await start({ evidenceStoreOptOut: true });
    expect((await p.call('/v1/capabilities')).body.evidenceStore).toEqual({ configured: false, optedOut: true });
    expect((await p.call('/v1/evidence-store/health')).body).toEqual({ configured: false, optedOut: true, destinations: [] });
  });

  it('the health route needs the admin credential', async () => {
    const d = dirs();
    const p = await plane(d, new StandInWorm());
    expect((await p.call('/v1/evidence-store/health', { token: 'not-the-token-000000000' })).status).toBe(401);
  });
});

describe('journal robustness (dual-store fixes)', () => {
  it('a torn final journal line is set aside and cut off, like the audit log; earlier damage still refuses', async () => {
    const d = { hostRoot: tmp('host'), evDir: tmp('ev') };
    const worm = new StandInWorm();
    const store = storeAt(d, worm);
    await store.put(evidenceObject(Buffer.from('one'), 'evidence-record', 'application/json'));
    const journal = join(d.evDir, 'journal.jsonl');
    const torn = '{"seq":4,"at":"2026-12-16T00:00:00.000Z","body":{"type":"rec';
    appendFileSync(journal, torn);
    const reopened = storeAt(d, worm);
    expect(reopened.recovery.tornTail).toMatchObject({ bytes: Buffer.byteLength(torn) });
    expect(readFileSync(reopened.recovery.tornTail!.savedAs, 'utf8')).toBe(torn);
    expect(readFileSync(journal, 'utf8').endsWith('\n')).toBe(true);
    await reopened.put(evidenceObject(Buffer.from('two'), 'evidence-record', 'application/json'));
    expect(() => storeAt(d, worm)).not.toThrow();
    const lines = readFileSync(journal, 'utf8').split('\n');
    writeFileSync(journal, `${lines[0]!.slice(0, 10)}\n${lines.slice(1).join('\n')}`);
    expect(() => storeAt(d, worm)).toThrow(EvidenceStoreError);
  });

  it('retryPending is single-flight: overlapping calls do not write twice', async () => {
    const d = { hostRoot: tmp('host'), evDir: tmp('ev') };
    const worm = new StandInWorm();
    const store = storeAt(d, worm);
    worm.down = true;
    await store.put(evidenceObject(Buffer.from('one'), 'evidence-record', 'application/json'));
    worm.down = false;
    const before = worm.puts;
    const [a, b] = [store.retryPending(), store.retryPending()];
    expect(a).toBe(b);
    await Promise.all([a, b]);
    expect(worm.puts - before).toBe(1);
  });

  it('spool temp names do not collide within one millisecond', async () => {
    const d = { hostRoot: tmp('host'), evDir: tmp('ev') };
    const worm = new StandInWorm();
    worm.down = true;
    const store = storeAt(d, worm);
    await Promise.all(Array.from({ length: 20 }, (_, i) => store.put(evidenceObject(Buffer.from(`o${i}`), 'evidence-record', 'application/json'))));
    expect(readdirSync(join(d.evDir, 'spool')).filter((n) => n.includes('.tmp-'))).toEqual([]);
    expect(readdirSync(join(d.evDir, 'spool'))).toHaveLength(20);
  });
});
