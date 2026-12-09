import { describe, expect, it } from 'vitest';
import { manifestProblems, MANIFEST_REQUIRED } from '../src/validate.js';
import { DIGEST, manifest } from './fixtures.js';

describe('manifest validation', () => {
  it('accepts the fixture manifest', () => {
    expect(manifestProblems(manifest())).toEqual([]);
  });

  it('refuses a non-object', () => {
    expect(manifestProblems(null)).toEqual(['$: expected an object']);
    expect(manifestProblems([])).toEqual(['$: expected an object']);
  });

  it('names every missing required field', () => {
    const { source, ...partial } = manifest() as unknown as Record<string, unknown>;
    const problems = manifestProblems(partial);
    expect(problems).toContain('$.source: required');
    expect(MANIFEST_REQUIRED).toContain('source');
  });

  it('refuses fields the contract does not declare', () => {
    const withExtra = { ...manifest(), trusted: true };
    expect(manifestProblems(withExtra)).toContain('$.trusted: not declared in the contract');
  });

  it('refuses an unknown kind', () => {
    expect(manifestProblems({ ...manifest(), kind: 'binary' }).join()).toMatch(/\$\.kind/);
  });

  it('refuses a mutable or non-https source', () => {
    expect(manifestProblems({ ...manifest(), source: { ...manifest().source, url: 'http://x' } })).toContain(
      '$.source.url: must be https',
    );
  });

  it('refuses a duplicate capability name', () => {
    const first = manifest().capabilities[0]!;
    const problems = manifestProblems({ ...manifest(), capabilities: [first, { ...first, version: '2.0.0' }] });
    expect(problems.join()).toMatch(/duplicate capability "text\.extract"/);
  });

  it('refuses an OCI reference whose digest disagrees with the manifest', () => {
    const problems = manifestProblems({
      ...manifest(),
      kind: 'oci-image',
      source: { ...manifest().source, ref: `acme/extractor@sha256:${'b'.repeat(64)}`, digest: DIGEST },
    });
    expect(problems.join()).toMatch(/does not match \$\.source\.digest/);
  });

  it('refuses a secret whose name is not a logical identifier', () => {
    const problems = manifestProblems({
      ...manifest(),
      secrets: [{ name: 'api-key', required: true, scope: 'acme' }],
    });
    expect(problems.join()).toMatch(/\$\.secrets\[0\]\.name/);
  });

  it('refuses an invalid ingestedAt date', () => {
    expect(manifestProblems({ ...manifest(), ingestedAt: '9 December 2026' }).join()).toMatch(/\$\.ingestedAt/);
  });
});
