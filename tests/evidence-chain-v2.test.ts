/**
 * F-18: the v1 evidence hash omitted the record id, so swapping ids between records was not
 * detected. v2 binds the id and a domain separator; v1 stays readable as a chain prefix only.
 * The last test pins what is still NOT detected on the host (a full rewrite), so F-18 stays open.
 */
import { createHash } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { EvidenceError, EvidenceLedger, evidenceHash, type EvidenceRecord } from '../src/evidence.js';
import { DIGEST } from './fixtures.js';

const base = { subject: 'acme/x', artifactDigest: DIGEST, payload: {} } as const;

function twoRecords(): [EvidenceRecord, EvidenceRecord] {
  const ledger = new EvidenceLedger();
  ledger.append({ ...base, kind: 'scan', phase: 'verified', issuer: 'scanner', at: '2026-12-15T10:00:00.000Z' });
  ledger.append({ ...base, kind: 'install', phase: 'verified', issuer: 'runner', at: '2026-12-15T10:01:00.000Z' });
  const [a, b] = ledger.snapshot();
  return [a!, b!];
}

/** Builds a legacy (v1) chain exactly as main `d79e6b3f` wrote it: no `hashVersion`, id outside the hash. */
function legacyChain(n: number): EvidenceRecord[] {
  const out: EvidenceRecord[] = [];
  let prev: string | null = null;
  for (let i = 0; i < n; i += 1) {
    const body = {
      id: `ev-legacy-${i}`,
      kind: 'scan' as const,
      phase: 'verified' as const,
      subject: 'acme/x',
      artifactDigest: DIGEST,
      issuer: 'scanner',
      at: `2026-12-1${i}T00:00:00.000Z`,
      payload: { i },
    };
    const hash = evidenceHash(body, prev, 1);
    out.push({ ...body, hash, prevHash: prev });
    prev = hash;
  }
  return out;
}

function swapIds(records: EvidenceRecord[]): EvidenceRecord[] {
  const a = records[0]!;
  const b = records[1]!;
  return [{ ...a, id: b.id }, { ...b, id: a.id }];
}

describe('evidence chain v2 (F-18)', () => {
  it('new records are v2 and bind the id', () => {
    const records = twoRecords();
    expect(records.every((r) => r.hashVersion === 2)).toBe(true);
    expect(new EvidenceLedger({ records }).verify()).toBe(2);
  });

  it('v1 regression: swapping ids between two legacy records is NOT detected (the original defect)', () => {
    expect(new EvidenceLedger({ records: swapIds(legacyChain(2)) }).verify()).toBe(2);
  });

  it('v2: swapping ids between two records is detected', () => {
    expect(() => new EvidenceLedger({ records: swapIds(twoRecords()) })).toThrow(/hash mismatch/);
  });

  it('v2: renaming a single record id is detected', () => {
    const [a, b] = twoRecords();
    expect(() => new EvidenceLedger({ records: [{ ...a, id: 'ev-forged' }, b] })).toThrow(EvidenceError);
  });

  it('v2: editing one field of one record is detected', () => {
    const [a, b] = twoRecords();
    expect(() => new EvidenceLedger({ records: [a, { ...b, issuer: 'someone-else' }] })).toThrow(/hash mismatch/);
  });

  it('v2: reordering records is detected', () => {
    const [a, b] = twoRecords();
    expect(() => new EvidenceLedger({ records: [b, a] })).toThrow(/prevHash mismatch/);
  });

  it('a v2 record stripped of its version (downgrade to v1) is detected', () => {
    const [a, b] = twoRecords();
    const { hashVersion: _v, ...stripped } = b;
    expect(() => new EvidenceLedger({ records: [a, stripped as EvidenceRecord] })).toThrow(EvidenceError);
  });

  it('an unknown hash version is refused', () => {
    const [a] = twoRecords();
    expect(() => new EvidenceLedger({ records: [{ ...a, hashVersion: 3 as unknown as 2 }] })).toThrow(/unknown hash version/);
  });

  it('compatible migration: a legacy chain restores, and new records continue it as v2', () => {
    const ledger = new EvidenceLedger({ records: legacyChain(3) });
    const next = ledger.append({ ...base, kind: 'install', phase: 'verified', issuer: 'runner' });
    expect(next.hashVersion).toBe(2);
    expect(next.prevHash).toBe(legacyChain(3)[2]!.hash);
    expect(new EvidenceLedger({ records: ledger.snapshot() }).verify()).toBe(4);
  });

  it('a legacy v1 record after a v2 record is refused', () => {
    const ledger = new EvidenceLedger({ records: legacyChain(1) });
    ledger.append({ ...base, kind: 'install', phase: 'verified', issuer: 'runner' });
    const tail = ledger.all().at(-1)!;
    const body = { id: 'ev-late-v1', kind: 'scan' as const, phase: 'verified' as const, subject: 'acme/x', artifactDigest: DIGEST, issuer: 'scanner', at: '2026-12-15T12:00:00.000Z', payload: {} };
    const late: EvidenceRecord = { ...body, hash: evidenceHash(body, tail.hash, 1), prevHash: tail.hash };
    expect(() => new EvidenceLedger({ records: [...ledger.snapshot(), late] })).toThrow(/legacy v1 record after a v2 record/);
  });

  it('the v2 hash is the documented formula', () => {
    const [a] = twoRecords();
    const { hash, prevHash, hashVersion: _v, ...body } = a;
    const canonical = (v: unknown): string =>
      v === null || typeof v !== 'object'
        ? JSON.stringify(v)
        : `{${Object.keys(v as object).sort().map((k) => `${JSON.stringify(k)}:${canonical((v as Record<string, unknown>)[k])}`).join(',')}}`;
    const expected = createHash('sha256').update('wasla-evidence-v2\n').update(canonical(body)).update(prevHash ?? '').digest('hex');
    expect(hash).toBe(expected);
  });

  it('STILL OPEN (F-18 / T-8): whoever controls the snapshot can rewrite the whole chain consistently', () => {
    const [a, b] = twoRecords();
    const forgedA = { ...a, issuer: 'forger' };
    const forgedB = { ...b };
    const strict = (r: EvidenceRecord, prev: string | null) =>
      evidenceHash({ id: r.id, kind: r.kind, phase: r.phase, subject: r.subject, artifactDigest: r.artifactDigest, issuer: r.issuer, at: r.at, payload: r.payload }, prev, 2);
    forgedA.hash = strict(forgedA, null);
    forgedB.prevHash = forgedA.hash;
    forgedB.hash = strict(forgedB, forgedA.hash);
    expect(new EvidenceLedger({ records: [forgedA, forgedB] }).verify()).toBe(2);
  });
});
