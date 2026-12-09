/**
 * Manifest validation.
 *
 * The registry used to accept any object that looked like a manifest: a
 * missing digest, an unknown kind or a duplicate capability name crossed the
 * boundary and only failed later, at plan time or never. `validateManifest`
 * is the single gate: the same rules as the published contract
 * (`schemas/tool-manifest.v1.schema.json`), plus the cross-field rules a
 * JSON schema cannot express, enforced before a record exists.
 *
 * The schema is the source of truth for shape; this module owns the rules
 * that need a second field (duplicate capability names, ref/digest agreement).
 */

import { TOOL_KINDS, type ToolKind, type ToolManifest } from './contracts.js';

export class ManifestError extends Error {
  constructor(
    message: string,
    readonly problems: string[],
  ) {
    super(message || 'invalid tool manifest');
    this.name = 'ManifestError';
  }
}

export const MANIFEST_REQUIRED = [
  'id',
  'name',
  'kind',
  'version',
  'source',
  'capabilities',
  'runtime',
  'secrets',
  'localPatches',
  'tests',
  'ingestedAt',
] as const;

const ID_PATTERN = /^[a-z0-9][a-z0-9-]*\/[a-z0-9][a-z0-9._-]*$/;
const VERSION_PATTERN = /^[0-9]+\.[0-9]+\.[0-9]+/;
const CAPABILITY_PATTERN = /^[a-z0-9]+(\.[a-z0-9-]+)+$/;
const SECRET_PATTERN = /^[A-Z][A-Z0-9_]*$/;
const SHA256_PATTERN = /^sha256:[a-f0-9]{64}$/;
const DATE_PATTERN = /^\d{4}-\d{2}-\d{2}$/;

type Json = unknown;

function isObject(value: Json): value is Record<string, Json> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

/**
 * Returns the list of problems; an empty list means the manifest may be
 * registered. Message text names the field path so a caller can fix it.
 */
export function manifestProblems(input: Json): string[] {
  const problems: string[] = [];
  if (!isObject(input)) return ['$: expected an object'];

  for (const key of MANIFEST_REQUIRED) if (!(key in input)) problems.push(`$.${key}: required`);
  for (const key of Object.keys(input)) {
    if (!(MANIFEST_REQUIRED as readonly string[]).includes(key)) problems.push(`$.${key}: not declared in the contract`);
  }
  if (problems.length > 0) return problems;

  const manifest = input as unknown as ToolManifest;

  if (typeof manifest.id !== 'string' || !ID_PATTERN.test(manifest.id)) {
    problems.push('$.id: must be "<owner>/<name>" in lower case');
  }
  if (typeof manifest.name !== 'string' || manifest.name.length === 0) problems.push('$.name: non-empty string required');
  if (!TOOL_KINDS.includes(manifest.kind as ToolKind)) {
    problems.push(`$.kind: must be one of ${TOOL_KINDS.join(', ')}`);
  }
  if (typeof manifest.version !== 'string' || !VERSION_PATTERN.test(manifest.version)) {
    problems.push('$.version: semver required');
  }

  if (!isObject(manifest.source)) {
    problems.push('$.source: object required');
  } else {
    const source = manifest.source as Record<string, Json>;
    for (const key of ['url', 'ref', 'digest', 'license', 'vendor']) {
      if (typeof source[key] !== 'string' || (source[key] as string).length === 0) {
        problems.push(`$.source.${key}: non-empty string required`);
      }
    }
    if (typeof source.url === 'string' && !/^https:\/\//.test(source.url)) {
      problems.push('$.source.url: must be https');
    }
    if (typeof source.digest === 'string' && source.digest.length < 12) {
      problems.push('$.source.digest: too short to identify an artifact');
    }
    if (typeof source.ref === 'string' && source.ref.length === 0) {
      problems.push('$.source.ref: must name an exact commit, tag or digest');
    }
  }

  const capabilities = manifest.capabilities;
  if (!Array.isArray(capabilities) || capabilities.length === 0) {
    problems.push('$.capabilities: at least one capability contract is required');
  } else {
    const seen = new Set<string>();
    capabilities.forEach((capability, index) => {
      const at = `$.capabilities[${index}]`;
      if (!isObject(capability)) {
        problems.push(`${at}: object required`);
        return;
      }
      const entry = capability as unknown as Record<string, Json>;
      if (typeof entry.name !== 'string' || !CAPABILITY_PATTERN.test(entry.name)) {
        problems.push(`${at}.name: must be a dotted capability id such as "text.extract"`);
      } else if (seen.has(entry.name)) {
        // Two contracts with one name make selection ambiguous: the planner
        // would validate output against whichever it found first.
        problems.push(`${at}.name: duplicate capability "${entry.name}"`);
      } else {
        seen.add(entry.name);
      }
      if (typeof entry.version !== 'string' || !/^[0-9]+\.[0-9]+\.[0-9]+$/.test(entry.version)) {
        problems.push(`${at}.version: exact semver required`);
      }
      if (!isObject(entry.input)) problems.push(`${at}.input: schema object required`);
      if (!isObject(entry.output)) problems.push(`${at}.output: schema object required`);
      if (!['none', 'read', 'write', 'external'].includes(entry.sideEffects as string)) {
        problems.push(`${at}.sideEffects: must be none|read|write|external`);
      }
    });
  }

  if (!isObject(manifest.runtime)) {
    problems.push('$.runtime: object required');
  } else {
    const runtime = manifest.runtime as unknown as Record<string, Json>;
    for (const key of ['memoryMb', 'cpus', 'network', 'writablePaths', 'privileged']) {
      if (!(key in runtime)) problems.push(`$.runtime.${key}: required`);
    }
    if (!Number.isInteger(runtime.memoryMb) || (runtime.memoryMb as number) < 16) {
      problems.push('$.runtime.memoryMb: integer >= 16 required');
    }
    if (typeof runtime.cpus !== 'number' || Number.isNaN(runtime.cpus) || runtime.cpus < 0.1) {
      problems.push('$.runtime.cpus: number >= 0.1 required');
    }
    if (!Array.isArray(runtime.network) || runtime.network.some((entry) => typeof entry !== 'string')) {
      problems.push('$.runtime.network: array of strings required');
    }
    if (!Array.isArray(runtime.writablePaths) || runtime.writablePaths.some((entry) => typeof entry !== 'string')) {
      problems.push('$.runtime.writablePaths: array of strings required');
    }
    if (typeof runtime.privileged !== 'boolean') problems.push('$.runtime.privileged: boolean required');
  }

  if (!Array.isArray(manifest.secrets)) {
    problems.push('$.secrets: array required');
  } else {
    manifest.secrets.forEach((secret, index) => {
      if (!isObject(secret)) {
        problems.push(`$.secrets[${index}]: object required`);
        return;
      }
      const entry = secret as unknown as Record<string, Json>;
      if (typeof entry.name !== 'string' || !SECRET_PATTERN.test(entry.name)) {
        problems.push(`$.secrets[${index}].name: logical upper-case name required`);
      }
      if (typeof entry.required !== 'boolean') problems.push(`$.secrets[${index}].required: boolean required`);
      if (typeof entry.scope !== 'string' || entry.scope.length === 0) {
        problems.push(`$.secrets[${index}].scope: non-empty string required`);
      }
    });
  }

  if (!Array.isArray(manifest.localPatches) || manifest.localPatches.some((entry) => typeof entry !== 'string')) {
    problems.push('$.localPatches: array of paths required');
  }
  if (!Array.isArray(manifest.tests)) {
    problems.push('$.tests: array required');
  } else {
    manifest.tests.forEach((test, index) => {
      if (!isObject(test)) {
        problems.push(`$.tests[${index}]: object required`);
        return;
      }
      const entry = test as unknown as Record<string, Json>;
      if (typeof entry.name !== 'string') problems.push(`$.tests[${index}].name: string required`);
      if (typeof entry.command !== 'string') problems.push(`$.tests[${index}].command: string required`);
      if (entry.lastResult !== undefined && !['pass', 'fail', 'unknown'].includes(entry.lastResult as string)) {
        problems.push(`$.tests[${index}].lastResult: must be pass|fail|unknown`);
      }
    });
  }

  if (typeof manifest.ingestedAt !== 'string' || !DATE_PATTERN.test(manifest.ingestedAt)) {
    problems.push('$.ingestedAt: ISO date (YYYY-MM-DD) required');
  }

  // Cross-field: an OCI reference that carries a digest must carry the same
  // digest the manifest claims. Otherwise the pull would fetch one artifact
  // and the install evidence would speak about another.
  if (isObject(manifest.source) && manifest.kind === 'oci-image') {
    const ref = (manifest.source as Record<string, Json>).ref;
    const digest = (manifest.source as Record<string, Json>).digest;
    if (typeof ref === 'string' && typeof digest === 'string') {
      const embedded = /@(sha256:[a-f0-9]{64})$/.exec(ref)?.[1];
      if (embedded && embedded !== digest) {
        problems.push(`$.source.ref: digest ${embedded} does not match $.source.digest ${digest}`);
      }
      if (!SHA256_PATTERN.test(digest)) problems.push('$.source.digest: an OCI image needs a sha256 digest');
    }
  }

  return problems;
}

/** Throws `ManifestError` when the manifest may not be registered. */
export function validateManifest(input: Json): asserts input is ToolManifest {
  const problems = manifestProblems(input);
  if (problems.length > 0) {
    throw new ManifestError(`invalid tool manifest: ${problems[0]}`, problems);
  }
}
