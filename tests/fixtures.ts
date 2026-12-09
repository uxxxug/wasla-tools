import type { CapabilityContract, ToolManifest } from '../src/contracts.js';

export const DIGEST = `sha256:${'a'.repeat(64)}`;
export const NPX_DIGEST = `sha512-${'b'.repeat(64)}`;

export const extractContract: CapabilityContract = {
  name: 'text.extract',
  version: '1.0.0',
  input: { type: 'object', required: ['text'], properties: { text: { type: 'string', minLength: 1 } }, additionalProperties: false },
  output: { type: 'object', required: ['text', 'length'], properties: { text: { type: 'string' }, length: { type: 'integer', minimum: 0 } }, additionalProperties: false },
  sideEffects: 'none',
};

export const translateContract: CapabilityContract = {
  name: 'text.translate',
  version: '1.0.0',
  input: { type: 'object', required: ['text'], properties: { text: { type: 'string' }, to: { type: 'string' } }, additionalProperties: false },
  output: { type: 'object', required: ['text'], properties: { text: { type: 'string' } }, additionalProperties: false },
  sideEffects: 'none',
};

export function manifest(overrides: Partial<ToolManifest> = {}): ToolManifest {
  return {
    id: 'acme/extractor',
    name: 'extractor',
    kind: 'cli',
    version: '1.2.3',
    source: {
      url: 'https://github.com/acme/extractor/releases/download/v1.2.3/extractor-linux-amd64',
      ref: 'v1.2.3',
      digest: DIGEST,
      license: 'MIT',
      vendor: 'acme',
    },
    capabilities: [extractContract],
    runtime: { memoryMb: 256, cpus: 1, network: [], writablePaths: [], privileged: false },
    secrets: [],
    localPatches: [],
    tests: [{ name: 'unit', command: 'npm test' }],
    ingestedAt: '2026-12-01',
    ...overrides,
  };
}

export const passingScan = {
  licenseSpdx: 'MIT',
  licenseCompatible: true,
  vulnerabilities: { critical: 0, high: 0, medium: 1, low: 0 },
  dependencyCount: 12,
  unpinnedDependencies: [],
  verdict: 'pass' as const,
  notes: [],
};
