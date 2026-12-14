import { describe, expect, it } from 'vitest';
import { chmodSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { AuditError, AuditLog, GENESIS, canonical, chainProblem, entryHash, type AuditEntry } from '../src/audit.js';

const actor = { kind: 'admin-token' as const };

function fill(log: AuditLog, n: number): void {
  for (let i = 0; i < n; i += 1) log.append({ action: 'run.requested', outcome: 'accepted', actor, subject: `plan-${i}`, detail: { i } });
}

function lines(file: string): AuditEntry[] {
  return readFileSync(file, 'utf8').trim().split('\n').map((line) => JSON.parse(line) as AuditEntry);
}

function write(file: string, entries: unknown[]): void {
  writeFileSync(file, entries.map((e) => JSON.stringify(e)).join('\n') + '\n');
}

describe('audit log (append-only, hash-chained)', () => {
  it('chains every entry to the previous one from a fixed genesis', () => {
    const log = new AuditLog();
    fill(log, 3);
    const entries = log.list();
    expect(entries.map((e) => e.seq)).toEqual([1, 2, 3]);
    expect(entries[0]!.prevHash).toBe(GENESIS);
    expect(entries[1]!.prevHash).toBe(entries[0]!.hash);
    expect(entries[2]!.prevHash).toBe(entries[1]!.hash);
    expect(log.head()).toBe(entries[2]!.hash);
    expect(log.verify()).toMatchObject({ ok: true, length: 3 });
  });

  it('hashes a canonical encoding: key order does not change the hash, content does', () => {
    expect(canonical({ b: 1, a: { d: 2, c: [3, { f: 1, e: 2 }] } })).toBe('{"a":{"c":[3,{"e":2,"f":1}],"d":2},"b":1}');
    const log = new AuditLog();
    const entry = log.append({ action: 'kill-switch.engaged', outcome: 'accepted', actor, subject: 'kill-switch', detail: { z: 1, a: 2 } });
    const { hash, ...rest } = entry;
    expect(entryHash({ ...rest, detail: { a: 2, z: 1 } })).toBe(hash);
    expect(entryHash({ ...rest, detail: { a: 2, z: 2 } })).not.toBe(hash);
  });

  it('returns copies: a caller cannot edit the log through what it read', () => {
    const log = new AuditLog();
    fill(log, 1);
    const [entry] = log.list();
    (entry!.detail as Record<string, unknown>).i = 999;
    entry!.outcome = 'refused';
    expect(log.list()[0]!.outcome).toBe('accepted');
    expect(log.verify().ok).toBe(true);
  });

  it('detects an edited, deleted, reordered or inserted entry', () => {
    const log = new AuditLog();
    fill(log, 4);
    const entries = log.list();
    const edited = entries.map((e) => ({ ...e }));
    edited[1] = { ...edited[1]!, outcome: 'refused' };
    expect(chainProblem(edited)).toMatch(/entry 2: hash does not match/);
    expect(chainProblem([entries[0]!, entries[2]!, entries[3]!])).toMatch(/seq 3 out of order/);
    expect(chainProblem([entries[1]!, entries[0]!])).toMatch(/seq 2 out of order/);
    // A re-sequenced deletion still breaks the chain at the link.
    const resequenced = [entries[0]!, { ...entries[2]!, seq: 2 }];
    expect(chainProblem(resequenced)).toMatch(/entry 2: prevHash/);
    // Rehashing the edited entry does not help: the next link no longer matches.
    const { hash: _h, ...body } = edited[1]!;
    edited[1] = { ...edited[1]!, hash: entryHash(body) };
    expect(chainProblem(edited)).toMatch(/entry 3: prevHash/);
  });

  it('persists with O_APPEND, continues the chain after a restart, and never rewrites earlier lines', () => {
    const dir = mkdtempSync(join(tmpdir(), 'audit-'));
    const file = join(dir, 'audit.log');
    const first = new AuditLog({ file });
    fill(first, 2);
    const before = readFileSync(file, 'utf8');
    const second = new AuditLog({ file });
    expect(second.length).toBe(2);
    expect(second.head()).toBe(first.head());
    fill(second, 1);
    const after = readFileSync(file, 'utf8');
    expect(after.startsWith(before)).toBe(true);
    expect(lines(file).map((e) => e.seq)).toEqual([1, 2, 3]);
    expect(second.verify()).toMatchObject({ ok: true, length: 3 });
  });

  it('refuses to load a tampered or damaged file (fail closed)', () => {
    const dir = mkdtempSync(join(tmpdir(), 'audit-'));
    const file = join(dir, 'audit.log');
    fill(new AuditLog({ file }), 3);
    const entries = lines(file);

    write(file, [entries[0], { ...entries[1], subject: 'someone-else' }, entries[2]]);
    expect(() => new AuditLog({ file })).toThrow(AuditError);
    expect(() => new AuditLog({ file })).toThrow(/tampered/);

    write(file, [entries[0], entries[2]]);
    expect(() => new AuditLog({ file })).toThrow(/out of order/);

    writeFileSync(file, `${JSON.stringify(entries[0])}\n{not json\n`);
    expect(() => new AuditLog({ file })).toThrow(/not JSON/);
  });

  it('notices a file changed under a running log', () => {
    const dir = mkdtempSync(join(tmpdir(), 'audit-'));
    const file = join(dir, 'audit.log');
    const log = new AuditLog({ file });
    fill(log, 2);
    const entries = lines(file);
    write(file, [entries[0]]);
    expect(log.verify()).toMatchObject({ ok: false });
  });

  it('throws when an entry cannot be written, and keeps nothing it did not persist', () => {
    if (process.getuid?.() === 0) return; // root ignores the permission bit this test relies on
    const dir = mkdtempSync(join(tmpdir(), 'audit-'));
    const file = join(dir, 'audit.log');
    const log = new AuditLog({ file });
    fill(log, 1);
    chmodSync(file, 0o400);
    expect(() => fill(log, 1)).toThrow(/cannot append/);
    expect(log.length).toBe(1);
    chmodSync(file, 0o600);
  });

  it('filters by subject and action and pages with after/limit', () => {
    const log = new AuditLog();
    fill(log, 5);
    log.append({ action: 'kill-switch.engaged', outcome: 'accepted', actor, subject: 'kill-switch' });
    expect(log.list({ action: 'kill-switch.engaged' })).toHaveLength(1);
    expect(log.list({ subject: 'plan-3' })[0]!.seq).toBe(4);
    expect(log.list({ after: 2, limit: 2 }).map((e) => e.seq)).toEqual([3, 4]);
  });
});
