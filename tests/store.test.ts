import { mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { SnapshotStore, StoreError } from '../src/store.js';
import { EvidenceLedger } from '../src/evidence.js';
import { ToolRegistry } from '../src/registry.js';
import { DIGEST, manifest } from './fixtures.js';

const dirs: string[] = [];
function dir(): string {
  const made = mkdtempSync(join(tmpdir(), 'wasla-tools-store-'));
  dirs.push(made);
  return made;
}
afterEach(() => {
  for (const entry of dirs.splice(0)) {
    // best effort: the OS will reclaim the temp dir anyway
    try {
      rmSync(entry, { recursive: true, force: true });
    } catch {
      /* ignore */
    }
  }
});

describe('snapshot store', () => {
  it('returns null for a missing file and refuses a corrupt one', () => {
    const base = dir();
    const store = new SnapshotStore(join(base, 'state.json'));
    expect(store.load()).toBeNull();
    writeFileSync(join(base, 'bad.json'), '{not json');
    expect(() => new SnapshotStore(join(base, 'bad.json')).load()).toThrow(StoreError);
  });

  it('writes atomically and round-trips a full plane state', () => {
    const path = join(dir(), 'state.json');
    const ledger = new EvidenceLedger();
    ledger.append({ kind: 'source-identified', phase: 'verified', subject: 'acme/extractor', artifactDigest: DIGEST, issuer: 'adapter' });
    const registry = new ToolRegistry(ledger);
    registry.register(manifest());

    const store = new SnapshotStore(path);
    store.save({ evidence: ledger.snapshot(), records: registry.list() });

    const loaded = store.load()!;
    expect(loaded.version).toBe(1);
    expect(loaded.evidence).toHaveLength(1);
    expect(loaded.records).toHaveLength(1);
    expect(statSync(path).mode & 0o077).toBe(0);

    // A second save replaces the file whole; it never truncates in place.
    store.save({ evidence: ledger.snapshot(), records: [] });
    expect(store.load()!.records).toHaveLength(0);
    expect(() => JSON.parse(readFileSync(path, 'utf8'))).not.toThrow();
  });

  it('restores a ledger only when its chain still verifies', () => {
    const ledger = new EvidenceLedger();
    const first = ledger.append({ kind: 'scan', phase: 'verified', subject: 'acme/x', artifactDigest: DIGEST, issuer: 'scanner' });
    const records = ledger.snapshot();
    const restored = new EvidenceLedger({ records });
    expect(restored.verify()).toBe(1);

    const tampered = records.map((record) => ({ ...record, issuer: 'someone-else' }));
    expect(() => new EvidenceLedger({ records: tampered })).toThrow(/hash mismatch/);
    expect(restored.get(first.id).hash).toBe(first.hash);
  });

  it('refuses a snapshot whose registry points at missing evidence', () => {
    const ledger = new EvidenceLedger();
    const registry = new ToolRegistry(ledger);
    registry.register(manifest());
    const records = registry.list().map((record) => ({ ...record, evidenceIds: ['ev-missing'] }));
    const restored = new ToolRegistry(ledger);
    expect(() => restored.restore(records)).toThrow(/unknown evidence/);
  });
});
