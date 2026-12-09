import { describe, expect, it } from 'vitest';
import { EvidenceLedger } from '../src/evidence.js';
import { RegistryError, ToolRegistry } from '../src/registry.js';
import { DIGEST, manifest, passingScan } from './fixtures.js';

function harness() {
  const ledger = new EvidenceLedger();
  const registry = new ToolRegistry(ledger);
  registry.register(manifest());
  const source = ledger.append({
    kind: 'source-identified',
    phase: 'verified',
    subject: 'acme/extractor',
    artifactDigest: DIGEST,
    issuer: 'adapter:cli',
  });
  const scan = ledger.append({ kind: 'scan', phase: 'verified', subject: 'acme/extractor', artifactDigest: DIGEST, issuer: 'scanner' });
  const install = ledger.append({ kind: 'install', phase: 'verified', subject: 'acme/extractor', artifactDigest: DIGEST, issuer: 'runner' });
  const health = ledger.append({ kind: 'healthcheck', phase: 'verified', subject: 'acme/extractor', artifactDigest: DIGEST, issuer: 'runner' });
  return { ledger, registry, source, scan, install, health };
}

describe('tool registry', () => {
  it('refuses to skip the lifecycle', () => {
    const { registry, health } = harness();
    expect(() => registry.transition({ id: 'acme/extractor', to: 'available', evidenceId: health.id, actor: 'test' })).toThrow(
      RegistryError,
    );
  });

  it('walks the lifecycle only with matching evidence', () => {
    const { registry, source, scan, install, health } = harness();
    registry.transition({ id: 'acme/extractor', to: 'scanning', evidenceId: source.id, actor: 'test' });
    registry.transition({ id: 'acme/extractor', to: 'accepted', evidenceId: scan.id, actor: 'test', scan: passingScan });
    registry.transition({ id: 'acme/extractor', to: 'installed', evidenceId: install.id, actor: 'test' });
    const record = registry.transition({ id: 'acme/extractor', to: 'available', evidenceId: health.id, actor: 'test' });
    expect(record.state).toBe('available');
    expect(registry.isUsable(record)).toBe(true);
    expect(registry.discrepancies()).toEqual([]);
  });

  it('refuses an install evidenced for a different artifact digest', () => {
    const { ledger, registry, source, scan } = harness();
    registry.transition({ id: 'acme/extractor', to: 'scanning', evidenceId: source.id, actor: 'test' });
    registry.transition({ id: 'acme/extractor', to: 'accepted', evidenceId: scan.id, actor: 'test', scan: passingScan });
    const foreign = ledger.append({
      kind: 'install',
      phase: 'verified',
      subject: 'acme/extractor',
      artifactDigest: `sha256:${'d'.repeat(64)}`,
      issuer: 'runner',
    });
    expect(() => registry.transition({ id: 'acme/extractor', to: 'installed', evidenceId: foreign.id, actor: 'test' })).toThrow(
      /install evidence is for/,
    );
  });

  it('refuses evidence issued for another tool', () => {
    const { ledger, registry, source } = harness();
    const foreign = ledger.append({
      kind: 'source-identified',
      phase: 'verified',
      subject: 'acme/other',
      artifactDigest: DIGEST,
      issuer: 'adapter',
    });
    expect(() => registry.transition({ id: 'acme/extractor', to: 'scanning', evidenceId: foreign.id, actor: 'test' })).toThrow(
      /belongs to acme\/other/,
    );
  });

  it('never reports an accepted tool as usable', () => {
    const { registry, source, scan } = harness();
    registry.transition({ id: 'acme/extractor', to: 'scanning', evidenceId: source.id, actor: 'test' });
    const record = registry.transition({ id: 'acme/extractor', to: 'accepted', evidenceId: scan.id, actor: 'test', scan: passingScan });
    expect(registry.isUsable(record)).toBe(false);
  });

  it('search finds by capability, not by name', () => {
    const { registry } = harness();
    expect(registry.list({ capability: 'text.extract' }).map((record) => record.manifest.id)).toEqual(['acme/extractor']);
    expect(registry.list({ text: 'extract' })).toHaveLength(1);
    expect(registry.list({ text: 'nothing-like-this' })).toHaveLength(0);
  });

  it('reports a record that claims acceptance without a scan', () => {
    const { ledger, registry } = harness();
    const source = ledger.append({
      kind: 'source-identified',
      phase: 'verified',
      subject: 'acme/extractor',
      artifactDigest: DIGEST,
      issuer: 'adapter',
    });
    registry.transition({ id: 'acme/extractor', to: 'scanning', evidenceId: source.id, actor: 'test' });
    const record = registry.get('acme/extractor');
    // Force the state to prove discrepancy reporting is not decorative.
    (record as { state: string }).state = 'accepted';
    expect(registry.discrepancies().map((entry) => entry.why)).toContain('no scan report stored on the record');
  });

  it('refuses a duplicate id', () => {
    const { registry } = harness();
    expect(() => registry.register(manifest())).toThrow(/already registered/);
  });
});
