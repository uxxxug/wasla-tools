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

  it('refuses an invalid manifest and leaves no record behind', () => {
    const ledger = new EvidenceLedger();
    const registry = new ToolRegistry(ledger);
    const broken = manifest({ source: { ...manifest().source, digest: '' } });
    expect(() => registry.register(broken)).toThrow(/invalid manifest/);
    expect(registry.list()).toHaveLength(0);
  });

  it('needs the actor who took the transition', () => {
    const { registry, source } = harness();
    expect(() => registry.transition({ id: 'acme/extractor', to: 'scanning', evidenceId: source.id, actor: '  ' })).toThrow(
      /actor/i,
    );
  });

  it('refuses operator evidence from an actor the deployment did not authorize', () => {
    const { ledger, registry, source } = harness();
    registry.transition({ id: 'acme/extractor', to: 'scanning', evidenceId: source.id, actor: 'test' });
    const operator = ledger.append({
      kind: 'operator',
      phase: 'verified',
      subject: 'acme/extractor',
      artifactDigest: null,
      issuer: 'ops@example',
    });
    expect(() =>
      registry.transition({ id: 'acme/extractor', to: 'removed', evidenceId: operator.id, actor: 'intruder' }),
    ).toThrow(/not an authorized operator/);
  });

  it('accepts operator evidence from an authorized operator', () => {
    const ledger = new EvidenceLedger();
    const registry = new ToolRegistry(ledger, { operators: ['ops@example'] });
    registry.register(manifest());
    const source = ledger.append({
      kind: 'source-identified',
      phase: 'verified',
      subject: 'acme/extractor',
      artifactDigest: DIGEST,
      issuer: 'adapter',
    });
    registry.transition({ id: 'acme/extractor', to: 'scanning', evidenceId: source.id, actor: 'ops@example' });
    const operator = ledger.append({
      kind: 'operator',
      phase: 'verified',
      subject: 'acme/extractor',
      artifactDigest: null,
      issuer: 'ops@example',
    });
    const record = registry.transition({
      id: 'acme/extractor',
      to: 'removed',
      evidenceId: operator.id,
      actor: 'ops@example',
    });
    expect(record.state).toBe('removed');
  });

  it('never treats a disabled tool as usable, and the planner skips it', () => {
    const ledger = new EvidenceLedger();
    const registry = new ToolRegistry(ledger, { operators: ['ops'] });
    registry.register(manifest());
    const subject = 'acme/extractor';
    const source = ledger.append({ kind: 'source-identified', phase: 'verified', subject, artifactDigest: DIGEST, issuer: 'adapter' });
    const scan = ledger.append({ kind: 'scan', phase: 'verified', subject, artifactDigest: DIGEST, issuer: 'scanner' });
    const install = ledger.append({ kind: 'install', phase: 'verified', subject, artifactDigest: DIGEST, issuer: 'runner' });
    const health = ledger.append({ kind: 'healthcheck', phase: 'verified', subject, artifactDigest: DIGEST, issuer: 'runner' });
    registry.transition({ id: subject, to: 'scanning', evidenceId: source.id, actor: 'ops' });
    registry.transition({ id: subject, to: 'accepted', evidenceId: scan.id, actor: 'ops', scan: passingScan });
    registry.transition({ id: subject, to: 'installed', evidenceId: install.id, actor: 'ops' });
    registry.transition({ id: subject, to: 'available', evidenceId: health.id, actor: 'ops' });
    const operator = ledger.append({ kind: 'operator', phase: 'verified', subject, artifactDigest: null, issuer: 'ops' });
    const record = registry.transition({ id: subject, to: 'disabled', evidenceId: operator.id, actor: 'ops' });
    expect(record.state).toBe('disabled');
    expect(registry.isUsable(record)).toBe(false);
    expect(ToolRegistry.usable(record)).toBe(false);
  });

  it('refuses acceptance backed by an unverified scan', () => {
    const { ledger, registry, source } = harness();
    registry.transition({ id: 'acme/extractor', to: 'scanning', evidenceId: source.id, actor: 'test' });
    const pending = ledger.append({ kind: 'scan', phase: 'completed', subject: 'acme/extractor', artifactDigest: DIGEST, issuer: 'scanner' });
    expect(() =>
      registry.transition({ id: 'acme/extractor', to: 'accepted', evidenceId: pending.id, actor: 'test' }),
    ).toThrow(/verified scan/);
  });
});
