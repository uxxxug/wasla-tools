import { describe, expect, it } from 'vitest';
import { classifyRisk, isolationProfile, licenseVerdict, maxRisk } from '../src/policy.js';
import { manifest, passingScan } from './fixtures.js';

describe('isolation policy', () => {
  it('starts a quiet tool at low risk and read-only', () => {
    const profile = isolationProfile({ manifest: manifest(), scan: passingScan });
    expect(profile.risk).toBe('low');
    expect(profile.network).toBe('none');
    expect(profile.filesystem).toBe('read-only');
    expect(profile.secrets).toEqual([]);
    expect(profile.requiresHumanApproval).toBe(false);
  });

  it('escalates on network, secrets and privileged execution', () => {
    const withNetwork = classifyRisk({
      manifest: manifest({ runtime: { memoryMb: 256, cpus: 1, network: ['api.example.com'], writablePaths: [], privileged: false } }),
      scan: passingScan,
    });
    expect(withNetwork.risk).toBe('medium');

    const privileged = classifyRisk({
      manifest: manifest({ runtime: { memoryMb: 256, cpus: 1, network: [], writablePaths: [], privileged: true } }),
      scan: passingScan,
    });
    expect(privileged.risk).toBe('critical');

    const requiredSecret = classifyRisk({
      manifest: manifest({ secrets: [{ name: 'API_TOKEN', required: true, scope: 'acme' }] }),
      scan: passingScan,
    });
    expect(requiredSecret.risk).toBe('high');
  });

  it('moves to critical on a critical vulnerability', () => {
    const verdict = classifyRisk({
      manifest: manifest(),
      scan: { ...passingScan, vulnerabilities: { critical: 1, high: 0, medium: 0, low: 0 } },
    });
    expect(verdict.risk).toBe('critical');
    expect(verdict.reasons.join(' ')).toMatch(/critical vulnerability/);
  });

  it('treats an unscanned tool as unverified, not as safe', () => {
    const verdict = classifyRisk({ manifest: manifest() });
    expect(verdict.risk).toBe('medium');
    expect(verdict.reasons.join(' ')).toMatch(/no scan report/);
  });

  it('clamps resource requests above the risk ceiling', () => {
    const profile = isolationProfile({
      manifest: manifest({ runtime: { memoryMb: 65536, cpus: 16, network: [], writablePaths: [], privileged: false } }),
      scan: passingScan,
    });
    expect(profile.memoryMb).toBe(1024);
    expect(profile.cpus).toBe(1);
    expect(profile.reasons.join(' ')).toMatch(/clamped/);
  });

  it('denies secrets to a critical tool', () => {
    const profile = isolationProfile({
      manifest: manifest({
        runtime: { memoryMb: 256, cpus: 1, network: [], writablePaths: [], privileged: true },
        secrets: [{ name: 'API_TOKEN', required: true, scope: 'acme' }],
      }),
      scan: passingScan,
    });
    expect(profile.risk).toBe('critical');
    expect(profile.secrets).toEqual([]);
    expect(profile.requiresHumanApproval).toBe(true);
  });

  it('reviews copyleft licences rather than assuming compatibility', () => {
    expect(licenseVerdict('MIT').compatible).toBe(true);
    expect(licenseVerdict('AGPL-3.0').compatible).toBe(false);
    expect(licenseVerdict('GPL-3.0').compatible).toBe(false);
    expect(licenseVerdict('WTFPL').compatible).toBe(false);
  });

  it('orders risk monotonically', () => {
    expect(maxRisk('low', 'high')).toBe('high');
    expect(maxRisk('critical', 'medium')).toBe('critical');
  });
});
