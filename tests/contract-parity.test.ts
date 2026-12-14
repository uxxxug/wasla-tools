import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { TOOL_KINDS } from '../src/contracts.js';
import { MANIFEST_REQUIRED } from '../src/validate.js';
import { TRANSITIONS } from '../src/registry.js';
import { CORE_ROLES, TOOL_PERMISSIONS, parsePrincipal } from '../src/identity.js';

/**
 * Consumer-side contract test.
 *
 * Core owns the tool-registry contracts; this repository consumes them. The
 * two copies were already drifting (different `$id`, different descriptions)
 * with nothing to catch it. The schemas are now vendored byte for byte from a
 * named Core commit, and this test fails if either the bytes or the meaning
 * move: the registry's states and kinds must equal the published enums, and
 * the validator's required fields must equal the manifest schema's.
 */

const root = new URL('..', import.meta.url).pathname;
const schemas = join(root, 'schemas');
const manifestSchema = JSON.parse(readFileSync(join(schemas, 'tool-manifest.v1.schema.json'), 'utf8')) as Record<string, any>;
const recordSchema = JSON.parse(readFileSync(join(schemas, 'tool-record.v1.schema.json'), 'utf8')) as Record<string, any>;
const pin = JSON.parse(readFileSync(join(schemas, 'PIN.json'), 'utf8')) as {
  source: string;
  commit: string;
  files: Record<string, string>;
  consumes: { contract: string; file: string; schema: string; required: string[]; roles: string[] };
  consumesToolAccess: { contract: string; request: { required: string[]; properties: string[] }; response: { required: string[] }; permissions: string[] };
};

function sha256(path: string): string {
  return `sha256:${createHash('sha256').update(readFileSync(path)).digest('hex')}`;
}

describe('Core contract parity', () => {
  it('vendors the published schemas unchanged', () => {
    expect(pin.source).toBe('uxxxug/wasla-core');
    expect(pin.commit).toMatch(/^[0-9a-f]{40}$/);
    expect(sha256(join(schemas, 'tool-manifest.v1.schema.json'))).toBe(pin.files['tool-manifest.v1.schema.json']);
    expect(sha256(join(schemas, 'tool-record.v1.schema.json'))).toBe(pin.files['tool-record.v1.schema.json']);
  });

  it('implements exactly the published kind enum', () => {
    expect([...TOOL_KINDS].sort()).toEqual([...manifestSchema.properties.kind.enum].sort());
  });

  it('implements exactly the published lifecycle states', () => {
    expect(Object.keys(TRANSITIONS).sort()).toEqual([...recordSchema.properties.state.enum].sort());
  });

  it('validates exactly the published required manifest fields', () => {
    expect([...MANIFEST_REQUIRED].sort()).toEqual([...manifestSchema.required].sort());
  });

  it('advertises one version of the manifest contract', () => {
    expect(manifestSchema.$id).toBe('https://wasla.dev/contracts/tools/tool-manifest.v1.schema.json');
    expect(recordSchema.$id).toBe('https://wasla.dev/contracts/tools/tool-record.v1.schema.json');
  });

  it('validates the pinned core-v1 AuthenticatedPrincipal (GET /v1/sessions/current)', () => {
    expect(pin.consumes.contract).toBe('GET /v1/sessions/current');
    expect(pin.consumes.schema).toBe('AuthenticatedPrincipal');
    expect([...CORE_ROLES]).toEqual(pin.consumes.roles);
    const sample: Record<string, unknown> = {
      principal_id: '11111111-1111-4111-8111-111111111111',
      identity_id: '22222222-2222-4222-8222-222222222222',
      session_id: '33333333-3333-4333-8333-333333333333',
      organization_ids: [],
      roles: ['service'],
      permissions: ['session.issue'],
      service_name: 'wasla-market',
    };
    expect(parsePrincipal(sample)).not.toBeNull();
    for (const field of pin.consumes.required) {
      const { [field]: _dropped, ...rest } = sample;
      expect(parsePrincipal(rest), `without ${field}`).toBeNull();
    }
  });

  it('asks the pinned POST /v1/tools/access/check for exactly the published tool permissions', () => {
    const access = pin.consumesToolAccess;
    expect(access.contract).toBe('POST /v1/tools/access/check');
    expect([...TOOL_PERMISSIONS]).toEqual(access.permissions);
    expect(access.request).toEqual({ required: ['permission'], properties: ['permission', 'organization_id'] });
    expect(access.response.required).toEqual(['allowed', 'principal_id', 'permission']);
  });
});
