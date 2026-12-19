/**
 * Write-ahead audit and its fault behaviour (DIRECTIVE §10.2).
 *
 * Invariant under test: no change to durable state exists without a durable
 * audit entry. Faults are injected at the file-system boundary of the audit
 * log (ENOSPC with a partial write, EIO on fsync, a failed rollback) and of
 * the state snapshot (a write that fails after the audit entry, i.e. the
 * crash window), and every case is restarted from disk to prove recovery.
 */
import { describe, expect, it } from 'vitest';
import * as nodeFs from 'node:fs';
import { appendFileSync, existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { AuditLog, chainProblem, type AuditEntry, type AuditFs } from '../src/audit.js';
import { createToolPlane } from '../src/server.js';
import { manifest } from './fixtures.js';
import { ADMIN, alice, bob, carol, fakeRunner, highRisk, promote, servers, start, waitFor } from './control-harness.js';

function faultyFs() {
  /** `failAfter`: let that many more writes through, then fail the next with ENOSPC. */
  /**
   * `skipFsync`: filler entries only. Tests that need >1000 entries after the
   * state mark append them through the real `append()` path (chain, write,
   * rollback) but without one fsync each: thousands of fsyncs on a CI disk
   * took longer than the 5 s test timeout (Node 26 job, run 50461690402).
   * Their durability is not what those tests assert; the engage that follows
   * runs with fsync on, and `fsyncs` counts that it did.
   */
  const f = { write: null as null | 'enospc' | 'eio', fsync: false, truncate: false, failAfter: null as number | null, skipFsync: false, fsyncs: 0 };
  const fs: Partial<AuditFs> = {
    writeSync: (fd, data) => {
      if (f.failAfter !== null) {
        if (f.failAfter === 0) {
          f.failAfter = null;
          throw Object.assign(new Error('ENOSPC: no space left on device, write'), { code: 'ENOSPC' });
        }
        f.failAfter -= 1;
      }
      if (f.write === 'enospc') {
        const bytes = typeof data === 'string' ? Buffer.from(data) : Buffer.from(data);
        nodeFs.writeSync(fd, bytes.subarray(0, Math.floor(bytes.length / 2))); // torn line on disk
        throw Object.assign(new Error('ENOSPC: no space left on device, write'), { code: 'ENOSPC' });
      }
      if (f.write === 'eio') throw Object.assign(new Error('EIO: i/o error, write'), { code: 'EIO' });
      return typeof data === 'string' ? nodeFs.writeSync(fd, data) : nodeFs.writeSync(fd, data);
    },
    fsyncSync: (fd) => {
      if (f.fsync) throw Object.assign(new Error('EIO: i/o error, fsync'), { code: 'EIO' });
      if (f.skipFsync) return;
      f.fsyncs += 1;
      nodeFs.fsyncSync(fd);
    },
    ftruncateSync: (fd, len) => {
      if (f.truncate) throw Object.assign(new Error('EIO: i/o error, ftruncate'), { code: 'EIO' });
      nodeFs.ftruncateSync(fd, len);
    },
  };
  return { f, fs };
}

const readLog = (dir: string): AuditEntry[] =>
  readFileSync(join(dir, 'audit.log'), 'utf8')
    .split('\n')
    .filter(Boolean)
    .map((line) => JSON.parse(line) as AuditEntry);

const fileIsClean = (dir: string) => {
  const raw = readFileSync(join(dir, 'audit.log'), 'utf8');
  return raw.length === 0 || raw.endsWith('\n');
};

describe('audit log file faults', () => {
  it('ENOSPC with a partial write: rolled back to the last entry, nothing torn, chain continues', () => {
    const dir = mkdtempSync(join(tmpdir(), 'audit-'));
    const { f, fs } = faultyFs();
    const log = new AuditLog({ file: join(dir, 'audit.log'), fs });
    log.append({ action: 'run.requested', outcome: 'accepted', actor: { kind: 'system' }, subject: 'a' });
    f.write = 'enospc';
    expect(() => log.append({ action: 'run.requested', outcome: 'accepted', actor: { kind: 'system' }, subject: 'b' })).toThrow(/ENOSPC/);
    expect(log.length).toBe(1);
    expect(fileIsClean(dir)).toBe(true);
    expect(readLog(dir)).toHaveLength(1);
    f.write = null;
    log.append({ action: 'run.requested', outcome: 'accepted', actor: { kind: 'system' }, subject: 'c' });
    expect(chainProblem(readLog(dir))).toBeNull();
    expect(log.verify().ok).toBe(true);
  });

  it('EIO on fsync: the unacknowledged line is removed, the entry is not kept', () => {
    const dir = mkdtempSync(join(tmpdir(), 'audit-'));
    const { f, fs } = faultyFs();
    const log = new AuditLog({ file: join(dir, 'audit.log'), fs });
    f.fsync = true;
    expect(() => log.append({ action: 'run.requested', outcome: 'accepted', actor: { kind: 'system' }, subject: 'a' })).toThrow(/fsync/);
    // rollback itself fsyncs, which fails too: the log stops (fail closed) rather than guess
    expect(log.failure).toMatch(/rollback failed/);
    expect(log.length).toBe(0);
    f.fsync = false;
    expect(() => log.append({ action: 'run.requested', outcome: 'accepted', actor: { kind: 'system' }, subject: 'b' })).toThrow(/needs recovery/);
    // a restart repairs whatever is on disk and continues
    const reopened = new AuditLog({ file: join(dir, 'audit.log') });
    reopened.append({ action: 'run.requested', outcome: 'accepted', actor: { kind: 'system' }, subject: 'c' });
    expect(reopened.verify().ok).toBe(true);
  });

  it('since(after) returns exactly seq after+1 … length for every boundary (no gap, no overlap, no cap)', () => {
    const log = new AuditLog();
    for (const size of [0, 1, 999, 1000, 1001, 2000, 2001]) {
      while (log.length < size) log.append({ action: 'run.refused', outcome: 'refused', actor: { kind: 'admin-token' }, subject: `s-${log.length}`, detail: {} });
      for (const after of [0, 1, 999, 1000, 1001, size - 1, size, size + 5, -3, 1.5]) {
        const tail = log.since(after);
        const first = Number.isInteger(after) && after > 0 ? after + 1 : 1;
        expect(tail.map((entry) => entry.seq)).toEqual(Array.from({ length: Math.max(size - first + 1, 0) }, (_, i) => first + i));
      }
    }
    // Copies: mutating the result does not touch the log.
    const [one] = log.since(0);
    one!.subject = 'tampered';
    expect(log.at(1)!.subject).toBe('s-0');
    expect(log.verify().ok).toBe(true);
  });

  it('a torn final line (crash mid-write) is set aside on open, never silently dropped', () => {
    const dir = mkdtempSync(join(tmpdir(), 'audit-'));
    const file = join(dir, 'audit.log');
    const log = new AuditLog({ file });
    log.append({ action: 'run.requested', outcome: 'accepted', actor: { kind: 'system' }, subject: 'a' });
    appendFileSync(file, '{"seq":2,"at":"2026-12-13T00:00:00.000Z","action":"kill-swi');
    const reopened = new AuditLog({ file });
    expect(reopened.length).toBe(1);
    expect(reopened.recovery.tornTail).toMatchObject({ bytes: Buffer.byteLength('{"seq":2,"at":"2026-12-13T00:00:00.000Z","action":"kill-swi') });
    const saved = readdirSync(dir).find((name) => name.startsWith('audit.log.torn-'))!;
    expect(readFileSync(join(dir, saved), 'utf8')).toBe('{"seq":2,"at":"2026-12-13T00:00:00.000Z","action":"kill-swi');
    expect(fileIsClean(dir)).toBe(true);
  });

  it('damage before the last line still refuses to open (fail closed)', () => {
    const dir = mkdtempSync(join(tmpdir(), 'audit-'));
    const file = join(dir, 'audit.log');
    const log = new AuditLog({ file });
    log.append({ action: 'run.requested', outcome: 'accepted', actor: { kind: 'system' }, subject: 'a' });
    log.append({ action: 'run.requested', outcome: 'accepted', actor: { kind: 'system' }, subject: 'b' });
    const lines = readFileSync(file, 'utf8').split('\n');
    writeFileSync(file, `${lines[0]!.slice(0, 20)}\n${lines[1]}\n`);
    expect(() => new AuditLog({ file })).toThrow(/not JSON/);
  });
});

async function planeWith(stateDir: string, faults: ReturnType<typeof faultyFs> | null = null, snapshotFault?: { fail: boolean }, runner = fakeRunner()) {
  return start(
    {
      stateDir,
      faults: {
        ...(faults ? { auditFs: faults.fs } : {}),
        ...(snapshotFault
          ? {
              beforeSnapshotSave: () => {
                if (snapshotFault.fail) throw new Error('ENOSPC: no space left on device, open');
              },
            }
          : {}),
      },
    },
    runner,
  );
}

const stop = async () => servers.pop()!();

describe('write-ahead audit over HTTP: no state change without a durable entry', () => {
  it('approval grant: audit write fails ⇒ 503, still pending in memory and on disk', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'plane-'));
    const faults = faultyFs();
    const p = await planeWith(dir, faults);
    promote(p.plane.registry, p.plane.ledger, highRisk());
    const plan = await p.planFor();
    const { approval } = (await p.call('/v1/approvals', { body: { planId: plan }, as: alice })).body;
    faults.f.write = 'enospc';
    const r = await p.call(`/v1/approvals/${approval.id}/decision`, { body: { decision: 'grant', reason: 'reviewed' }, as: bob });
    expect(r.status).toBe(503);
    expect(r.body.error).toBe('AUDIT_WRITE_FAILED');
    expect(p.plane.approvals.get(approval.id).status).toBe('pending');
    expect(fileIsClean(dir)).toBe(true);
    // the run is still blocked: nothing was granted
    faults.f.write = null;
    expect((await p.call(`/v1/plans/${plan}/runs`, { body: {}, as: alice })).body.run.status).toBe('blocked');
    await stop();
    const again = await planeWith(dir);
    expect(again.plane.approvals.get(approval.id).status).toBe('pending');
    expect(again.plane.audit.verify().ok).toBe(true);
  });

  it('approval deny and request: same — refused without a durable entry', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'plane-'));
    const faults = faultyFs();
    const p = await planeWith(dir, faults);
    promote(p.plane.registry, p.plane.ledger, highRisk());
    const plan = await p.planFor();
    faults.f.write = 'eio';
    expect((await p.call('/v1/approvals', { body: { planId: plan }, as: alice })).status).toBe(503);
    expect(p.plane.approvals.list()).toHaveLength(0);
    faults.f.write = null;
    const { approval } = (await p.call('/v1/approvals', { body: { planId: plan }, as: alice })).body;
    faults.f.write = 'eio';
    expect((await p.call(`/v1/approvals/${approval.id}/decision`, { body: { decision: 'deny', reason: 'no' }, as: bob })).status).toBe(503);
    expect(p.plane.approvals.get(approval.id).status).toBe('pending');
  });

  it('kill switch release: audit fails ⇒ stays engaged, runner stays latched, survives restart', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'plane-'));
    const faults = faultyFs();
    const runner = fakeRunner();
    const p = await planeWith(dir, faults, undefined, runner);
    await p.call('/v1/kill-switch', { body: { engaged: true, reason: 'incident' } });
    faults.f.write = 'enospc';
    const r = await p.call('/v1/kill-switch', { body: { engaged: false, reason: 'all clear' }, as: bob });
    expect(r.status).toBe(503);
    expect(p.plane.killSwitch.engaged).toBe(true);
    expect(runner.kills.map((k) => k.engaged)).toEqual([true]);
    await stop();
    faults.f.write = null;
    const again = await planeWith(dir);
    expect(again.plane.killSwitch.engaged).toBe(true);
    expect((await again.call('/v1/audit-log?action=kill-switch.released')).body.entries).toHaveLength(0);
  });

  it('kill switch engage: never refused for a full disk — entry kept in the outbox, plane degraded', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'plane-'));
    const faults = faultyFs();
    const p = await planeWith(dir, faults);
    faults.f.write = 'eio';
    const r = await p.call('/v1/kill-switch', { body: { engaged: true, reason: 'disk is full and something is wrong' } });
    expect(r.status).toBe(200);
    expect(r.body.killSwitch.engaged).toBe(true);
    expect(r.body.audit).toMatchObject({ recorded: false });
    const caps = (await p.call('/v1/capabilities')).body;
    expect(caps.audit.pending).toBeGreaterThanOrEqual(1);
    expect(caps.durability.writable).toBe(false);
    await stop();
    faults.f.write = null;
    const again = await planeWith(dir);
    expect(again.plane.killSwitch.engaged).toBe(true);
    const engaged = (await again.call('/v1/audit-log?action=kill-switch.engaged')).body.entries;
    expect(engaged).toHaveLength(1);
    expect(engaged[0].detail).toMatchObject({ reason: 'disk is full and something is wrong', auditError: expect.stringMatching(/EIO/) });
    // a second restart does not duplicate the flushed outbox entry
    await stop();
    const third = await planeWith(dir);
    expect((await third.call('/v1/audit-log?action=kill-switch.engaged')).body.entries).toHaveLength(1);
    expect(third.plane.audit.verify().ok).toBe(true);
  });

  it('tool register, transition and evidence: audit fails ⇒ 503 and no change', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'plane-'));
    const faults = faultyFs();
    const p = await planeWith(dir, faults);
    faults.f.write = 'enospc';
    expect((await p.call('/v1/tools', { body: manifest({ id: 'acme/new' }) })).status).toBe(503);
    expect(() => p.plane.registry.get('acme/new')).toThrow(/unknown tool/);
    faults.f.write = null;
    expect((await p.call('/v1/tools', { body: manifest({ id: 'acme/new' }) })).status).toBe(201);
    const before = p.plane.ledger.all().length;
    faults.f.write = 'enospc';
    expect((await p.call('/v1/evidence', { body: { kind: 'operator', phase: 'verified', subject: 'acme/new', artifactDigest: null, issuer: 'ops' } })).status).toBe(503);
    expect(p.plane.ledger.all().length).toBe(before);
    faults.f.write = null;
    const ev = (await p.call('/v1/evidence', { body: { kind: 'operator', phase: 'verified', subject: 'acme/new', artifactDigest: null, issuer: 'ops' } })).body;
    faults.f.write = 'enospc';
    expect((await p.call('/v1/tools/acme%2Fnew/transition', { body: { to: 'removed', evidenceId: ev.id, actor: 'ops-1' } })).status).toBe(503);
    expect(p.plane.registry.get('acme/new').state).toBe('discovered');
    await stop();
    faults.f.write = null;
    const again = await planeWith(dir);
    expect(again.plane.registry.get('acme/new').state).toBe('discovered');
    expect(again.plane.ledger.all().map((e) => e.id)).toContain(ev.id);
    const accepted = again.plane.audit.list({ limit: 1000 }).filter((e) => e.outcome === 'accepted').map((e) => e.action);
    expect(accepted).toEqual(['tool.registered', 'evidence.posted']);
  });

  it('state write fails after the audit entry (crash window): degraded at once, reconciled on restart', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'plane-'));
    const snap = { fail: false };
    const p = await planeWith(dir, null, snap);
    promote(p.plane.registry, p.plane.ledger, highRisk());
    await p.call('/v1/kill-switch', { body: { engaged: true, reason: 'incident' } });
    snap.fail = true;
    const r = await p.call('/v1/kill-switch', { body: { engaged: false, reason: 'all clear' }, as: bob });
    expect(r.status).toBe(503);
    expect(r.body.error).toBe('STATE_NOT_DURABLE');
    const seq = (await p.call('/v1/audit-log?action=kill-switch.released')).body.entries[0].seq;
    // degraded: no run, no approval, no further mutation, until restart
    const plan = await p.planFor();
    expect((await p.call(`/v1/plans/${plan}/runs`, { body: {}, as: alice })).body.error).toBe('PLANE_DEGRADED');
    expect((await p.call('/v1/approvals', { body: { planId: plan }, as: alice })).body.error).toBe('PLANE_DEGRADED');
    expect((await p.call('/v1/tools', { body: manifest({ id: 'acme/other' }) })).body.error).toBe('PLANE_DEGRADED');
    expect((await p.call('/v1/capabilities')).body.tiers.low.executable).toBe(false);
    // stopping still works while degraded
    expect((await p.call('/v1/kill-switch', { body: { engaged: true, reason: 'again' } })).status).toBe(200);
    await stop();
    snap.fail = false;
    const again = await planeWith(dir, null, snap);
    expect(again.plane.killSwitch.engaged).toBe(true); // the release never became durable
    const recovered = (await again.call('/v1/audit-log?action=audit.recovered')).body.entries;
    expect(recovered.at(-1).detail.kind).toBe('not-applied');
    expect(recovered.at(-1).detail.entries.map((e: { seq: number }) => e.seq)).toContain(seq);
    expect(again.plane.audit.verify().ok).toBe(true);
    // and the plane is writable again
    expect((await again.call('/v1/kill-switch', { body: { engaged: false, reason: 'all clear now' }, as: bob })).status).toBe(200);
  });

  it('an engage that reached the log but not state.json is re-applied on restart', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'plane-'));
    const snap = { fail: false };
    const p = await planeWith(dir, null, snap);
    await p.call('/v1/kill-switch', { body: { engaged: false, reason: 'noop' }, as: bob }); // writes a first snapshot
    snap.fail = true;
    const r = await p.call('/v1/kill-switch', { body: { engaged: true, reason: 'stop now' } });
    expect(r.status).toBe(200);
    expect(r.body.durable).toBe(false);
    await stop();
    snap.fail = false;
    const again = await planeWith(dir);
    expect(again.plane.killSwitch.state()).toMatchObject({ engaged: true, reason: expect.stringMatching(/recovered: engage audited at entry \d+/) });
  });

  it('an engage more than 1000 entries after the state mark is still re-applied on restart', async () => {
    // Recovery used audit.list({ after, limit: 1000 }), which is capped at 1000:
    // refused decisions do not write state.json, so 1000 of them between the
    // mark and an engage hid the engage and the plane restarted released.
    const dir = mkdtempSync(join(tmpdir(), 'plane-'));
    const snap = { fail: false };
    const faults = faultyFs();
    const p = await planeWith(dir, faults, snap);
    await p.call('/v1/kill-switch', { body: { engaged: false, reason: 'noop' }, as: bob }); // writes a first snapshot (the mark)
    faults.f.skipFsync = true;
    for (let i = 0; i < 1000; i += 1) {
      p.plane.audit.append({ action: 'run.refused', outcome: 'refused', actor: { kind: 'admin-token' }, subject: `plan-${i}`, detail: { code: 'NO_SUCH_PLAN' } });
    }
    faults.f.skipFsync = false;
    const synced = faults.f.fsyncs;
    snap.fail = true;
    const r = await p.call('/v1/kill-switch', { body: { engaged: true, reason: 'stop now' } });
    expect(r.status).toBe(200);
    expect(r.body.durable).toBe(false);
    expect(faults.f.fsyncs).toBeGreaterThan(synced); // the engage entry itself was fsynced
    await stop();
    snap.fail = false;
    const again = await planeWith(dir);
    expect(again.plane.killSwitch.state()).toMatchObject({ engaged: true, reason: expect.stringMatching(/recovered: engage audited at entry \d+/) });
  });

  it('an outbox entry already in the log after entry 1000 is not appended again on restart', async () => {
    // The outbox de-duplication read audit.list({ after: 0, limit: 1000 }):
    // an outbox entry that reached the log beyond entry 1000 (then a crash
    // before state.json dropped it) was not seen and was appended twice.
    const dir = mkdtempSync(join(tmpdir(), 'plane-'));
    const p = await planeWith(dir);
    await p.call('/v1/kill-switch', { body: { engaged: true, reason: 'drill' }, as: bob }); // first snapshot
    await p.call('/v1/kill-switch', { body: { engaged: false, reason: 'drill over' }, as: bob });
    expect(existsSync(join(dir, 'state.json'))).toBe(true);
    await stop();
    const file = join(dir, 'audit.log');
    // Filler appended without one fsync per entry (see faultyFs `skipFsync`).
    const filler = faultyFs();
    filler.f.skipFsync = true;
    const log = new AuditLog({ file, fs: filler.fs });
    for (let i = 0; i < 1000; i += 1) {
      log.append({ action: 'run.refused', outcome: 'refused', actor: { kind: 'admin-token' }, subject: `plan-${i}`, detail: { code: 'NO_SUCH_PLAN' } });
    }
    const queued = { action: 'run.finished' as const, outcome: 'failed' as const, actor: { kind: 'system' as const }, subject: 'run-x', detail: { status: 'failed', outboxId: 'outbox-beyond-1000' } };
    log.append(queued);
    expect(log.length).toBeGreaterThan(1000);
    // state.json still holds the entry in its outbox: the crash came before the state write.
    const statePath = join(dir, 'state.json');
    const state = JSON.parse(readFileSync(statePath, 'utf8')) as Record<string, unknown>;
    writeFileSync(statePath, JSON.stringify({ ...state, pendingAudit: [queued] }));
    const again = await planeWith(dir);
    const copies = again.plane.audit.list({ after: 0, limit: 1000 }).concat(again.plane.audit.list({ after: 1000, limit: 1000 }))
      .filter((entry) => (entry.detail as { outboxId?: unknown } | undefined)?.outboxId === 'outbox-beyond-1000');
    expect(copies).toHaveLength(1);
    expect(again.plane.audit.verify().ok).toBe(true);
  });

  it('an engage beyond entry 1000 is re-applied even when the restart also sets aside a torn tail', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'plane-'));
    const snap = { fail: false };
    const faults = faultyFs();
    const p = await planeWith(dir, faults, snap);
    await p.call('/v1/kill-switch', { body: { engaged: false, reason: 'noop' }, as: bob });
    faults.f.skipFsync = true;
    for (let i = 0; i < 2500; i += 1) {
      p.plane.audit.append({ action: 'run.refused', outcome: 'refused', actor: { kind: 'admin-token' }, subject: `plan-${i}`, detail: { code: 'NO_SUCH_PLAN' } });
    }
    faults.f.skipFsync = false;
    const synced = faults.f.fsyncs;
    snap.fail = true;
    expect((await p.call('/v1/kill-switch', { body: { engaged: true, reason: 'stop now' } })).status).toBe(200);
    expect(faults.f.fsyncs).toBeGreaterThan(synced); // the engage entry itself was fsynced
    await stop();
    appendFileSync(join(dir, 'audit.log'), '{"seq":9999,"partial');
    snap.fail = false;
    const again = await planeWith(dir);
    expect(again.plane.killSwitch.state()).toMatchObject({ engaged: true, reason: expect.stringMatching(/recovered: engage audited at entry \d+/) });
    expect(again.plane.audit.verify().ok).toBe(true);
    const recovered = again.plane.audit.since(2500).filter((entry) => entry.action === 'audit.recovered');
    expect(recovered.map((entry) => (entry.detail as { kind?: string }).kind)).toContain('torn-tail');
    // A second restart finds the engage durable and recovers nothing again.
    const before = again.plane.audit.length;
    await stop();
    const third = await planeWith(dir);
    expect(third.plane.killSwitch.state().engaged).toBe(true);
    expect(third.plane.audit.since(before).filter((entry) => entry.action === 'audit.recovered')).toHaveLength(0);
  });

  it('recovery over a long log (100 000 entries after the mark) finds the engage at the end in bounded time', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'plane-'));
    const snap = { fail: false };
    const p = await planeWith(dir, null, snap);
    await p.call('/v1/kill-switch', { body: { engaged: false, reason: 'noop' }, as: bob });
    await stop();
    // Append directly to the file (no fsync per entry) to keep the test fast; same chain format.
    const log = new AuditLog({ file: join(dir, 'audit.log') });
    const entries = log.since(0);
    let prev = entries[entries.length - 1]!.hash;
    const { entryHash } = await import('../src/audit.js');
    const lines: string[] = [];
    for (let seq = log.length + 1; seq <= log.length + 100_000; seq += 1) {
      const body = { seq, at: '2026-12-16T00:00:00.000Z', action: 'run.refused', outcome: 'refused', actor: { kind: 'admin-token' }, subject: `plan-${seq}`, detail: { code: 'NO_SUCH_PLAN' }, prevHash: prev };
      const hash = entryHash(body as never);
      lines.push(JSON.stringify({ ...body, hash }));
      prev = hash;
    }
    appendFileSync(join(dir, 'audit.log'), lines.join('\n') + '\n');
    const big = new AuditLog({ file: join(dir, 'audit.log') });
    expect(big.verify().ok).toBe(true);
    big.append({ action: 'kill-switch.engaged', outcome: 'accepted', actor: { kind: 'admin-token' }, subject: 'kill-switch', detail: { reason: 'late engage' } });
    const t0 = Date.now();
    const again = await planeWith(dir);
    const elapsed = Date.now() - t0;
    expect(again.plane.killSwitch.state()).toMatchObject({ engaged: true });
    expect(elapsed).toBeLessThan(30_000);
  }, 120_000);

  it('approval consumption is audited before it is used; if the log fails the tool does not run', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'plane-'));
    const faults = faultyFs();
    const p = await planeWith(dir, faults);
    promote(p.plane.registry, p.plane.ledger, highRisk());
    const plan = await p.planFor();
    const { approval } = (await p.call('/v1/approvals', { body: { planId: plan }, as: alice })).body;
    await p.call(`/v1/approvals/${approval.id}/decision`, { body: { decision: 'grant', reason: 'reviewed' }, as: bob });
    // fail exactly the consumption append (run.requested succeeds first)
    faults.f.failAfter = 1;
    const r = await p.call(`/v1/plans/${plan}/runs`, { body: {}, as: alice });
    expect(r.body.run.status).toBe('blocked');
    expect(JSON.stringify(r.body.run.steps)).toMatch(/not used: cannot append/);
    expect(p.runner.calls).toEqual([]);
    expect(p.plane.approvals.get(approval.id).status).toBe('granted');
  });

  it('run.finished that cannot be written is not stderr-only: reported, kept in the outbox, flushed on restart', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'plane-'));
    const faults = faultyFs();
    const runner = fakeRunner();
    const p = await planeWith(dir, faults, undefined, runner);
    promote(p.plane.registry, p.plane.ledger, manifest());
    const plan = await p.planFor();
    runner.onExecute = () => {
      faults.f.write = 'enospc'; // the disk fills while the tool runs
    };
    const r = await p.call(`/v1/plans/${plan}/runs`, { body: {}, as: carol });
    expect(r.status).toBe(200);
    expect(r.body.run.status).toBe('verified');
    expect(r.body.audit).toMatchObject({ recorded: false, error: expect.stringMatching(/ENOSPC/) });
    const caps = (await p.call('/v1/capabilities')).body;
    expect(caps.audit.pending).toBe(1);
    expect(caps.durability.degraded.reason).toMatch(/run\.finished/);
    const state = JSON.parse(readFileSync(join(dir, 'state.json'), 'utf8'));
    expect(state.pendingAudit).toHaveLength(1);
    expect(state.pendingAudit[0]).toMatchObject({ action: 'run.finished', subject: r.body.run.id });
    await stop();
    faults.f.write = null;
    const again = await planeWith(dir);
    const finished = (await again.call('/v1/audit-log?action=run.finished')).body.entries;
    expect(finished).toHaveLength(1);
    expect(finished[0]).toMatchObject({ subject: r.body.run.id, detail: { status: 'verified' } });
    expect(JSON.parse(readFileSync(join(dir, 'state.json'), 'utf8')).pendingAudit).toBeUndefined();
  });

  it('refuses to start when state.json was written after audit entries the log no longer has', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'plane-'));
    const p = await planeWith(dir);
    await p.call('/v1/kill-switch', { body: { engaged: true, reason: 'incident' } });
    await stop();
    rmSync(join(dir, 'audit.log'));
    writeFileSync(join(dir, 'audit.log'), '');
    expect(() => createToolPlane({ adminToken: ADMIN, stateDir: dir })).toThrow(/truncated or replaced audit log/);
  });

  it('a torn audit tail from a crash is recorded on restart and the plane keeps going', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'plane-'));
    const p = await planeWith(dir);
    await p.call('/v1/kill-switch', { body: { engaged: true, reason: 'incident' } });
    await stop();
    appendFileSync(join(dir, 'audit.log'), '{"seq":99,"partial');
    const again = await planeWith(dir);
    const recovered = (await again.call('/v1/audit-log?action=audit.recovered')).body.entries;
    expect(recovered[0].detail).toMatchObject({ kind: 'torn-tail', bytes: 18 });
    expect(existsSync(recovered[0].detail.savedAs)).toBe(true);
    expect(again.plane.audit.verify().ok).toBe(true);
    expect((await again.call('/v1/kill-switch')).body.killSwitch.engaged).toBe(true);
  });

  it('cancellation still happens when the log cannot take it, and is reported', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'plane-'));
    const faults = faultyFs();
    const runner = fakeRunner();
    runner.behaviour = 'hang';
    const p = await planeWith(dir, faults, undefined, runner);
    promote(p.plane.registry, p.plane.ledger, manifest());
    const plan = await p.planFor();
    const started = await p.call(`/v1/plans/${plan}/runs?wait=false`, { body: {}, as: carol });
    await waitFor(() => runner.calls.length === 1);
    faults.f.write = 'eio';
    const r = await p.call(`/v1/runs/${started.body.run.id}/cancel`, { body: { reason: 'stop it' }, as: carol });
    expect(r.status).toBe(202);
    expect(r.body.audit).toMatchObject({ recorded: false });
    await waitFor(async () => (await p.call(`/v1/runs/${started.body.run.id}`)).body.run.status === 'cancelled');
  });
});
