/**
 * Seeded property fuzzing of the trust boundary.
 *
 * Everything a tool author controls (the manifest, its runtime requests, its
 * egress allowlist, the runner command table an operator provisions) is fed
 * through the gates with random and mutated input. The properties:
 *
 *  - the gates never throw on hostile input (they return problems or a typed
 *    refusal — never a TypeError deep in the code);
 *  - a manifest with a missing, extra or ill-typed field is rejected;
 *  - a derived isolation profile never exceeds its tier ceiling, never grants
 *    network without an allowlist and never hands secrets to a critical tool;
 *  - an egress rule is always a DNS name + valid port (no wildcard, no IP);
 *  - a critical tool is never satisfied by anything short of a VM boundary.
 *
 * No new dependency: a small deterministic PRNG (mulberry32). FUZZ_SEED makes
 * a failure reproducible; FUZZ_RUNS scales the iteration count (CI runs a
 * larger dedicated fuzz step). A failing case prints its seed and iteration.
 */

import { describe, expect, it } from 'vitest';
import type { RiskClass, ScanReport, ToolManifest } from '../src/contracts.js';
import { classifyRisk, isolationProfile } from '../src/policy.js';
import { parseAllowlist } from '../src/runner/egress.js';
import { validateRunnerCommand } from '../src/runner/local.js';
import { enforcementGaps, type Enforcement, type IsolationLevel } from '../src/runner/tiers.js';
import { MANIFEST_REQUIRED, ManifestError, manifestProblems, validateManifest } from '../src/validate.js';
import { manifest as baseManifest } from './fixtures.js';

const RUNS = Math.max(1, Number.parseInt(process.env.FUZZ_RUNS ?? '400', 10) || 400);
const SEED = (Number.parseInt(process.env.FUZZ_SEED ?? '', 10) || 0x5eed_2026) >>> 0;

function mulberry32(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

class Gen {
  constructor(readonly next: () => number) {}
  int(lo: number, hi: number): number {
    return lo + Math.floor(this.next() * (hi - lo + 1));
  }
  bool(p = 0.5): boolean {
    return this.next() < p;
  }
  pick<T>(items: readonly T[]): T {
    return items[this.int(0, items.length - 1)]!;
  }
  string(max = 24): string {
    const alphabets = [
      'abcdefghijklmnopqrstuvwxyz0123456789',
      'ABCDEFGHIJKLMNOPQRSTUVWXYZ_',
      '-._/:@*?#%&=+ \t\n\\\'"`$(){}[];|<>~!',
      '\u0000\u202e\u200b\ufeff\ud83d\ude00\u0627\u0644\u0648',
    ];
    let out = '';
    const n = this.int(0, max);
    for (let i = 0; i < n; i++) {
      const alphabet = this.pick(alphabets);
      out += alphabet[this.int(0, alphabet.length - 1)];
    }
    return out;
  }
  /** An arbitrary JSON-ish value, including prototype-pollution keys and odd numbers. */
  value(depth = 0): unknown {
    const leaf = [
      () => null,
      () => undefined,
      () => this.bool(),
      () => this.int(-1e9, 1e9),
      () => this.pick([NaN, Infinity, -Infinity, -0, 1e308, Number.MAX_SAFE_INTEGER + 2, 0.5]),
      () => this.string(),
      () => this.pick(['__proto__', 'constructor', 'prototype', 'toString', 'hasOwnProperty']),
    ];
    if (depth >= 3 || this.bool(0.4)) return this.pick(leaf)();
    if (this.bool()) return Array.from({ length: this.int(0, 4) }, () => this.value(depth + 1));
    const obj: Record<string, unknown> = {};
    for (let i = 0; i < this.int(0, 5); i++) {
      const key = this.bool(0.2) ? this.pick(['__proto__', 'constructor', 'prototype']) : this.string(8);
      Object.defineProperty(obj, key, { value: this.value(depth + 1), enumerable: true, configurable: true, writable: true });
    }
    return obj;
  }
}

function forAll(name: string, body: (g: Gen, i: number) => void): void {
  it(`${name} (${RUNS} cases, seed ${SEED})`, () => {
    const g = new Gen(mulberry32(SEED ^ hash(name)));
    for (let i = 0; i < RUNS; i++) {
      try {
        body(g, i);
      } catch (error) {
        const message = error instanceof Error ? error.message : String(error);
        throw new Error(`${name}: case ${i} failed (FUZZ_SEED=${SEED}): ${message}`);
      }
    }
  });
}

function hash(text: string): number {
  let h = 2166136261;
  for (const ch of text) h = Math.imul(h ^ ch.charCodeAt(0), 16777619);
  return h >>> 0;
}

function clone<T>(value: T): T {
  return JSON.parse(JSON.stringify(value)) as T;
}

const CEILING: Record<RiskClass, { memoryMb: number; cpus: number; pids: number }> = {
  low: { memoryMb: 1024, cpus: 1, pids: 128 },
  medium: { memoryMb: 2048, cpus: 2, pids: 256 },
  high: { memoryMb: 4096, cpus: 2, pids: 512 },
  critical: { memoryMb: 4096, cpus: 4, pids: 512 },
};

function randomScan(g: Gen): ScanReport | undefined {
  if (g.bool(0.2)) return undefined;
  const licenseSpdx = g.pick(['MIT', 'Apache-2.0', 'GPL-3.0', 'AGPL-3.0', 'SSPL-1.0', 'Proprietary', g.string(8)]);
  return {
    licenseSpdx,
    licenseCompatible: g.bool(),
    vulnerabilities: { critical: g.bool(0.7) ? 0 : g.int(1, 2), high: g.bool(0.6) ? 0 : g.int(1, 3), medium: g.int(0, 5), low: g.int(0, 9) },
    dependencyCount: g.int(0, 500),
    unpinnedDependencies: g.bool(0.3) ? [g.string(10)] : [],
    verdict: g.pick(['pass', 'review', 'block'] as const),
    notes: [],
  };
}

/** A structurally valid manifest whose runtime, secrets and patches vary. */
function randomValidManifest(g: Gen): ToolManifest {
  const m = baseManifest();
  m.runtime = {
    memoryMb: g.int(1, 16384),
    cpus: g.int(1, 32),
    network: g.bool(0.6) ? [] : Array.from({ length: g.int(1, 3) }, (_, i) => `api${i}.example.com`),
    writablePaths: g.bool(0.6) ? [] : ['/workspace'],
    privileged: g.bool(0.1),
  };
  m.secrets = g.bool(0.6) ? [] : [{ name: 'API_TOKEN', required: g.bool(), scope: 'upstream api' }];
  m.localPatches = g.bool(0.8) ? [] : ['patches/fix.patch'];
  return m;
}

describe('fuzz: manifest validation', () => {
  it('the fixture manifest is accepted (fuzz baseline)', () => {
    expect(manifestProblems(baseManifest())).toEqual([]);
  });

  forAll('manifestProblems never throws on arbitrary input and validateManifest agrees with it', (g) => {
    const input = g.value();
    const problems = manifestProblems(input);
    expect(Array.isArray(problems)).toBe(true);
    for (const p of problems) expect(typeof p).toBe('string');
    if (problems.length > 0) {
      expect(() => validateManifest(input)).toThrow(ManifestError);
    }
  });

  forAll('removing any required field is rejected', (g) => {
    const m = clone(baseManifest()) as unknown as Record<string, unknown>;
    const key = g.pick(MANIFEST_REQUIRED);
    delete m[key];
    const problems = manifestProblems(m);
    expect(problems).toContain(`$.${key}: required`);
    expect(() => validateManifest(m)).toThrow(ManifestError);
  });

  forAll('an undeclared top-level field is rejected', (g) => {
    const m = clone(baseManifest()) as unknown as Record<string, unknown>;
    let key = g.string(10);
    if ((MANIFEST_REQUIRED as readonly string[]).includes(key) || key === '') key = `x-${key}extra`;
    m[key] = g.value();
    if (m[key] === undefined) m[key] = null;
    expect(manifestProblems(m).length).toBeGreaterThan(0);
  });

  forAll('replacing a required field with a random value never throws and wrong types are rejected', (g) => {
    const m = clone(baseManifest()) as unknown as Record<string, unknown>;
    const key = g.pick(MANIFEST_REQUIRED);
    const original = m[key];
    const replacement = g.value();
    m[key] = replacement;
    const problems = manifestProblems(m);
    expect(Array.isArray(problems)).toBe(true);
    const sameType =
      replacement !== null &&
      typeof replacement === typeof original &&
      Array.isArray(replacement) === Array.isArray(original);
    if (!sameType) expect(problems.length, `${key}=${JSON.stringify(replacement)}`).toBeGreaterThan(0);
  });

  forAll('mutating nested source/runtime fields never throws', (g) => {
    const m = clone(baseManifest()) as unknown as { source: Record<string, unknown>; runtime: Record<string, unknown> };
    const target = g.bool() ? m.source : m.runtime;
    const keys = Object.keys(target);
    const key = g.bool(0.85) ? g.pick(keys) : g.string(6);
    target[key] = g.value();
    expect(() => manifestProblems(m)).not.toThrow();
  });

  // The pinned contract allows sha256:… / sha512-… / commit digests of at
  // least 12 characters; the per-kind format is enforced by the ingestion
  // adapter and the runner executes only bytes whose sha256 matches.
  forAll('a source digest shorter than the contract minimum is rejected', (g) => {
    const m = clone(baseManifest());
    m.source.digest = g.string(11);
    expect(manifestProblems(m).length).toBeGreaterThan(0);
  });
});

describe('fuzz: risk classification and isolation profile', () => {
  forAll('profiles stay within the tier ceiling and never over-grant', (g) => {
    const manifest = randomValidManifest(g);
    const scan = randomScan(g);
    const disposableSandbox = g.bool();
    const { risk } = classifyRisk({ manifest, scan });
    const profile = isolationProfile({ manifest, scan, disposableSandbox });

    expect(profile.risk).toBe(risk);
    const ceiling = CEILING[profile.risk];
    expect(profile.memoryMb).toBeLessThanOrEqual(ceiling.memoryMb);
    expect(profile.memoryMb).toBeLessThanOrEqual(manifest.runtime.memoryMb);
    expect(profile.cpus).toBeLessThanOrEqual(ceiling.cpus);
    expect(profile.cpus).toBeLessThanOrEqual(manifest.runtime.cpus);
    expect(profile.pids).toBe(ceiling.pids);

    if (manifest.runtime.network.length === 0) {
      expect(profile.network).toBe('none');
      expect(profile.networkAllowlist).toEqual([]);
    } else {
      expect(profile.network).toBe('egress-allowlist');
      expect(profile.networkAllowlist).toEqual(manifest.runtime.network);
    }
    for (const host of profile.networkAllowlist) expect(manifest.runtime.network).toContain(host);
    expect(profile.filesystem).toBe(manifest.runtime.writablePaths.length === 0 ? 'read-only' : 'workspace');

    if (profile.risk === 'critical') expect(profile.secrets).toEqual([]);
    for (const s of profile.secrets) expect(manifest.secrets.map((x) => x.name)).toContain(s);
    if (profile.risk === 'critical' || profile.risk === 'high') expect(profile.requiresHumanApproval).toBe(true);
    if (scan === undefined || scan.verdict !== 'pass') expect(profile.requiresHumanApproval).toBe(true);
    if (!scan) expect(['medium', 'high', 'critical']).toContain(profile.risk);
    if (manifest.runtime.privileged) expect(profile.risk).not.toBe('low');
    expect(profile.reasons.length).toBeGreaterThan(0);
  });
});

describe('fuzz: tier enforcement', () => {
  const levels: IsolationLevel[] = ['none', 'namespace-sandbox', 'vm'];
  forAll('no attested enforcement below the tier requirement passes the gate', (g) => {
    const manifest = randomValidManifest(g);
    const profile = isolationProfile({ manifest, scan: randomScan(g) });
    const production = g.bool();
    const enforcement: Enforcement | undefined = g.bool(0.1)
      ? undefined
      : {
          runner: g.string(8),
          level: g.pick(levels),
          seccomp: g.bool() ? `sha256:${'d'.repeat(64)}` : null,
          cgroup: g.bool(),
          network: g.pick(['none', 'egress-proxy', 'host'] as const),
        };
    const gaps = enforcementGaps(profile, enforcement, { production });
    expect(Array.isArray(gaps)).toBe(true);
    if (!enforcement) return void expect(gaps.length).toBeGreaterThan(0);
    if (profile.risk === 'critical' && enforcement.level !== 'vm') expect(gaps.length).toBeGreaterThan(0);
    if (enforcement.level === 'none') expect(gaps.length).toBeGreaterThan(0);
    if (!enforcement.seccomp) expect(gaps.length).toBeGreaterThan(0);
    if (enforcement.network === 'host') expect(gaps.length).toBeGreaterThan(0);
    if (production && !enforcement.cgroup) expect(gaps.length).toBeGreaterThan(0);
    if (profile.network === 'none' && enforcement.network !== 'none') expect(gaps.length).toBeGreaterThan(0);
  });
});

describe('fuzz: egress allowlist parsing', () => {
  const HOST_RE = /^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$/;

  function hostish(g: Gen): string {
    const forms = [
      () => g.string(30),
      () => `${g.pick(['', 'https://', 'http://', 'ftp://', 'HTTPS://'])}${g.pick(['api', '*', 'x-y', '127.0.0.1', '[::1]', '169.254.169.254', 'a..b', '-bad', 'ok'])}.${g.pick(['example.com', 'com', '', 'internal', '*'])}${g.pick(['', ':443', ':0', ':65536', ':99999', ':80', ':-1', ':a'])}${g.pick(['', '/', '/path?q=1', '#frag', '@evil.com'])}`,
      () => g.pick(['*', '*.example.com', '0.0.0.0', '::', 'localhost:22', '10.0.0.1:443', 'https://user:pw@host.com', '\u0430pple.com', 'EXAMPLE.COM']),
    ];
    return g.pick(forms)();
  }

  forAll('every accepted rule is a DNS name with a valid port; everything else is a plain Error', (g) => {
    const entries = Array.from({ length: g.int(0, 3) }, () => (g.bool(0.05) ? (g.value() as string) : hostish(g)));
    let rules: ReturnType<typeof parseAllowlist> | undefined;
    try {
      rules = parseAllowlist(entries);
    } catch (error) {
      expect(error).toBeInstanceOf(Error);
      expect(error).not.toBeInstanceOf(TypeError);
      expect(error).not.toBeInstanceOf(RangeError);
      return;
    }
    expect(rules).toHaveLength(entries.length);
    for (const rule of rules) {
      expect(rule.host).toMatch(HOST_RE);
      expect(rule.host).not.toContain('*');
      expect(rule.host).not.toMatch(/^\d+(\.\d+){3}$/);
      expect(Number.isInteger(rule.port)).toBe(true);
      expect(rule.port).toBeGreaterThanOrEqual(1);
      expect(rule.port).toBeLessThanOrEqual(65535);
    }
  });

  it('wildcards, IP literals and non-https schemes are always refused', () => {
    for (const bad of ['*', '*.example.com', '127.0.0.1', '10.0.0.1:443', '[::1]', '::1', 'http://example.com', 'ftp://example.com', 'example.com:0', 'example.com:65536']) {
      expect(() => parseAllowlist([bad]), bad).toThrow(Error);
    }
  });
});

describe('fuzz: runner command table', () => {
  forAll('validateRunnerCommand never throws and refuses relative or free-form commands', (g) => {
    const entry = g.bool(0.5)
      ? (g.value() as Record<string, unknown>)
      : {
          artifactPath: g.pick([`/opt/tools/${g.string(6)}`, g.string(10), './tool', 'tool', '']),
          ...(g.bool(0.4) ? { interpreter: g.pick(['/usr/bin/node', 'node', g.string(8)]) } : {}),
          ...(g.bool(0.3) ? { interpreterDigest: g.pick([`sha256:${'e'.repeat(64)}`, g.string(20)]) } : {}),
          ...(g.bool(0.3) ? { args: g.bool() ? [g.string(5)] : (g.value() as unknown) } : {}),
          ...(g.bool(0.15) ? { command: g.string(10) } : {}),
        };
    const safeEntry = entry !== null && typeof entry === 'object' ? entry : {};
    const problems = validateRunnerCommand('fuzz', safeEntry as never);
    expect(Array.isArray(problems)).toBe(true);
    const e = safeEntry as Record<string, unknown>;
    if (typeof e.artifactPath !== 'string' || !e.artifactPath.startsWith('/')) expect(problems.length).toBeGreaterThan(0);
    if (e.command !== undefined) expect(problems.length).toBeGreaterThan(0);
    if (e.interpreter !== undefined && (typeof e.interpreter !== 'string' || !e.interpreter.startsWith('/'))) {
      expect(problems.length).toBeGreaterThan(0);
    }
  });
});
