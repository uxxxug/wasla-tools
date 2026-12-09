import { describe, expect, it } from 'vitest';
import { EvidenceError, EvidenceLedger } from '../src/evidence.js';
import { DIGEST } from './fixtures.js';

describe('evidence ledger', () => {
  it('chains records and verifies them', () => {
    const ledger = new EvidenceLedger();
    ledger.append({ kind: 'source-identified', phase: 'verified', subject: 'acme/x', artifactDigest: DIGEST, issuer: 'adapter' });
    ledger.append({ kind: 'scan', phase: 'verified', subject: 'acme/x', artifactDigest: DIGEST, issuer: 'scanner' });
    expect(ledger.verify()).toBe(2);
  });

  it('detects an edited record', () => {
    const ledger = new EvidenceLedger();
    ledger.append({ kind: 'scan', phase: 'verified', subject: 'acme/x', artifactDigest: DIGEST, issuer: 'scanner' });
    const second = ledger.append({ kind: 'install', phase: 'verified', subject: 'acme/x', artifactDigest: DIGEST, issuer: 'runner' });
    (second as { issuer: string }).issuer = 'someone-else';
    expect(() => ledger.verify()).toThrow(EvidenceError);
  });

  it('refuses secret-bearing payloads', () => {
    const ledger = new EvidenceLedger();
    expect(() =>
      ledger.append({
        kind: 'install',
        phase: 'verified',
        subject: 'acme/x',
        artifactDigest: DIGEST,
        issuer: 'runner',
        payload: { auth: { apiKey: 'sk-live-123' } },
      }),
    ).toThrow(/secret-bearing key/);
  });

  it('refuses a verified claim backed by a non-verified phase', () => {
    const ledger = new EvidenceLedger();
    const record = ledger.append({ kind: 'execution', phase: 'completed', subject: 'acme/x', artifactDigest: DIGEST, issuer: 'runner' });
    expect(() =>
      ledger.assertVerified({ subject: 'acme/x', artifactDigest: DIGEST, evidenceId: record.id, measuredDigest: DIGEST }),
    ).toThrow(/not "verified"/);
  });

  it('refuses a claim whose measured artifact is not the evidenced one', () => {
    const ledger = new EvidenceLedger();
    const record = ledger.append({ kind: 'execution', phase: 'verified', subject: 'acme/x', artifactDigest: DIGEST, issuer: 'runner' });
    expect(() =>
      ledger.assertVerified({
        subject: 'acme/x',
        artifactDigest: DIGEST,
        evidenceId: record.id,
        measuredDigest: `sha256:${'c'.repeat(64)}`,
      }),
    ).toThrow(/measured artifact/);
  });

  it('refuses evidence that belongs to another subject', () => {
    const ledger = new EvidenceLedger();
    const record = ledger.append({ kind: 'execution', phase: 'verified', subject: 'acme/x', artifactDigest: DIGEST, issuer: 'runner' });
    expect(() =>
      ledger.assertVerified({ subject: 'acme/y', artifactDigest: DIGEST, evidenceId: record.id, measuredDigest: DIGEST }),
    ).toThrow(/belongs to acme\/x/);
  });
});
