import { describe, expect, it } from 'vitest';
import { AdapterError, planInstall, supportedKinds } from '../src/adapters/index.js';
import { DIGEST, manifest, NPX_DIGEST } from './fixtures.js';

describe('ingestion adapters', () => {
  it('covers every kind in the mandate', () => {
    expect(supportedKinds().sort()).toEqual(
      ['cli', 'connector', 'http-openapi', 'mcp', 'npm', 'oci-image', 'pypi', 'wasm'].sort(),
    );
  });

  it('produces a verifiable plan with digests for each kind', () => {
    const cases = [
      manifest({ id: 'acme/cli', kind: 'cli' }),
      manifest({ id: 'acme/wasm', kind: 'wasm' }),
      manifest({ id: 'acme/npm', kind: 'npm', source: { ...manifest().source, digest: NPX_DIGEST } }),
      manifest({ id: 'acme/oci', kind: 'oci-image', source: { ...manifest().source, ref: DIGEST } }),
      manifest({ id: 'acme/py', kind: 'pypi' }),
      manifest({ id: 'acme/mcp', kind: 'mcp' }),
      manifest({ id: 'acme/http', kind: 'http-openapi', source: { ...manifest().source, url: 'https://api.example.com/openapi.json' } }),
      manifest({ id: 'acme/connector', kind: 'connector' }),
    ];
    for (const item of cases) {
      const plan = planInstall(item);
      expect(plan.artifactDigest).toBe(item.source.digest);
      expect(plan.steps.length).toBeGreaterThan(0);
      expect(plan.steps.some((step) => step.op === 'verify')).toBe(true);
      for (const step of plan.steps) expect(step.expectation.length).toBeGreaterThan(0);
    }
  });

  it('refuses an OCI image referenced by a mutable tag', () => {
    const item = manifest({ id: 'acme/oci', kind: 'oci-image', source: { ...manifest().source, ref: 'latest' } });
    expect(() => planInstall(item)).toThrow(/digest, not by tag/);
  });

  it('refuses an npm package with no integrity hash', () => {
    const item = manifest({ id: 'acme/npm', kind: 'npm', source: { ...manifest().source, digest: 'unknown' } });
    expect(() => planInstall(item)).toThrow(AdapterError);
  });

  it('refuses an MCP server that declares no capability', () => {
    const item = manifest({ id: 'acme/mcp', kind: 'mcp', capabilities: [] });
    expect(() => planInstall(item)).toThrow(/at least one capability/);
  });

  it('refuses a plaintext HTTP API', () => {
    const item = manifest({ id: 'acme/http', kind: 'http-openapi', source: { ...manifest().source, url: 'http://api.example.com' } });
    expect(() => planInstall(item)).toThrow(/https/);
  });

  it('keeps the npm install script-free by default', () => {
    const plan = planInstall(manifest({ id: 'acme/npm', kind: 'npm', source: { ...manifest().source, digest: NPX_DIGEST } }));
    const install = plan.steps.find((step) => step.op === 'install')!;
    expect(install.command).toContain('--ignore-scripts');
  });

  it('requires hashes for Python packages', () => {
    const plan = planInstall(manifest({ id: 'acme/py', kind: 'pypi' }));
    expect(plan.steps.some((step) => step.command.includes('--require-hashes'))).toBe(true);
  });
});
