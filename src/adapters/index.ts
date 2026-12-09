/**
 * Ingestion adapters.
 *
 * Section 5.2 of the mandate: not every tool runs the same way, so each kind
 * gets its own adapter, and all adapters honour one lifecycle contract:
 * discover → verify → install → run → stop → update → uninstall.
 *
 * An adapter never executes anything here. It produces a *plan* — the exact
 * commands, digests and probes a runner must perform — plus the checks that
 * turn the result into evidence. Execution belongs to the isolated runner.
 */

import type { IsolationProfile, ToolKind, ToolManifest } from '../contracts.js';

export interface AdapterStep {
  /** `fetch` | `verify` | `install` | `run` | `probe` | `stop` | `remove`. */
  op: 'fetch' | 'verify' | 'install' | 'run' | 'probe' | 'stop' | 'remove';
  command: string[];
  /** What a reviewer should be able to check afterwards. */
  expectation: string;
  timeoutMs: number;
}

export interface InstallPlan {
  kind: ToolKind;
  toolId: string;
  artifactDigest: string;
  /** Working directory the runner must create for this tool, relative to the sandbox root. */
  sandboxPath: string;
  steps: AdapterStep[];
  /** Checks that must pass before `installed`/`available` evidence may be issued. */
  probes: Array<{ name: string; expect: string }>;
  notes: string[];
}

export interface ToolAdapter {
  readonly kind: ToolKind;
  /** Rejects manifests that cannot be ingested by this adapter at all. */
  accepts(manifest: ToolManifest): { ok: true } | { ok: false; reason: string };
  /**
   * The isolation profile is optional because a plan may be inspected before
   * a scan exists; when supplied, resource and network flags are taken from
   * the policy's clamped profile rather than from the tool's own claims.
   */
  plan(manifest: ToolManifest, isolation?: IsolationProfile): InstallPlan;
}

export class AdapterError extends Error {
  constructor(message: string, readonly kind: ToolKind) {
    super(message);
    this.name = 'AdapterError';
  }
}

const SANDBOX_ROOT = '/run/wasla-tools';

function sandboxPath(manifest: ToolManifest): string {
  const safe = manifest.id.replace(/[^a-z0-9._-]+/gi, '-').toLowerCase();
  return `${SANDBOX_ROOT}/${safe}/${manifest.version}`;
}

function requireRef(manifest: ToolManifest, pattern: RegExp, what: string): void {
  if (!pattern.test(manifest.source.ref)) {
    throw new AdapterError(`${manifest.kind}: ref "${manifest.source.ref}" is not ${what}`, manifest.kind);
  }
}

const ociAdapter: ToolAdapter = {
  kind: 'oci-image',
  accepts: (manifest) => {
    const ref = manifest.source.ref;
    if (!/^sha256:[a-f0-9]{64}$/.test(ref) && !/^[^:]+@sha256:[a-f0-9]{64}$/.test(ref)) {
      return { ok: false, reason: 'an OCI image must be referenced by digest, not by tag' };
    }
    // A reference carrying its own digest must agree with the digest the
    // manifest claims; otherwise the pull fetches one artifact while every
    // install/healthcheck record speaks about another.
    const embedded = /@(sha256:[a-f0-9]{64})$/.exec(ref)?.[1] ?? (/^sha256:[a-f0-9]{64}$/.test(ref) ? ref : undefined);
    if (embedded && embedded !== manifest.source.digest) {
      return { ok: false, reason: `reference digest ${embedded} does not match manifest digest ${manifest.source.digest}` };
    }
    return { ok: true };
  },
  plan: (manifest, isolation) => {
    const dir = sandboxPath(manifest);
    const image = manifest.source.ref;
    const readOnly = isolation ? isolation.filesystem === 'read-only' : manifest.runtime.writablePaths.length === 0;
    const memory = isolation ? isolation.memoryMb : manifest.runtime.memoryMb;
    const cpus = isolation ? isolation.cpus : manifest.runtime.cpus;
    const pids = isolation ? isolation.pids : 128;
    const network = isolation
      ? isolation.network === 'none'
        ? 'none'
        : 'bridge'
      : manifest.runtime.network.length === 0
        ? 'none'
        : 'bridge';
    return {
      kind: 'oci-image',
      toolId: manifest.id,
      artifactDigest: manifest.source.digest,
      sandboxPath: dir,
      steps: [
        {
          op: 'fetch',
          command: ['docker', 'pull', image],
          expectation: 'pull resolves the exact digest in the manifest',
          timeoutMs: 600_000,
        },
        {
          op: 'verify',
          // The image id is the config digest; the reference digest is the
          // manifest digest the record is about. Compare the latter.
          command: ['docker', 'image', 'inspect', '--format', '{{index .RepoDigests 0}}', image],
          expectation: `RepoDigests reports ${manifest.source.digest}`,
          timeoutMs: 30_000,
        },
        {
          op: 'run',
          command: [
            'docker',
            'run',
            '--rm',
            ...(readOnly ? ['--read-only'] : []),
            '--network',
            network,
            '--memory',
            `${memory}m`,
            '--cpus',
            String(cpus),
            '--pids-limit',
            String(pids),
            image,
          ],
          expectation: 'container starts with the isolation flags derived by policy, not by the tool',
          timeoutMs: 120_000,
        },
      ],
      probes: [
        { name: 'image-digest', expect: manifest.source.digest },
        { name: 'container-start', expect: 'exit code 0 or a documented non-zero run result' },
      ],
      notes: ['no host mount, no docker socket, no network unless policy allows an egress allowlist'],
    };
  },
};

const wasmAdapter: ToolAdapter = {
  kind: 'wasm',
  accepts: (manifest) =>
    /^sha256:[a-f0-9]{64}$/.test(manifest.source.digest)
      ? { ok: true }
      : { ok: false, reason: 'a WASM module must have a sha256 artifact digest' },
  plan: (manifest) => {
    const dir = sandboxPath(manifest);
    return {
      kind: 'wasm',
      toolId: manifest.id,
      artifactDigest: manifest.source.digest,
      sandboxPath: dir,
      steps: [
        {
          op: 'fetch',
          command: ['curl', '-fsSL', '-o', `${dir}/module.wasm`, manifest.source.url],
          expectation: 'downloaded bytes hash to the manifest digest',
          timeoutMs: 120_000,
        },
        {
          op: 'verify',
          command: ['sha256sum', `${dir}/module.wasm`],
          expectation: `sha256sum prints ${manifest.source.digest}`,
          timeoutMs: 10_000,
        },
        {
          op: 'probe',
          command: ['wasmtime', 'run', '--dir', `${dir}::/data`, `${dir}/module.wasm`, '--help'],
          expectation: 'module instantiates with WASI preopens and no network capability',
          timeoutMs: 30_000,
        },
      ],
      probes: [
        { name: 'digest', expect: manifest.source.digest },
        { name: 'instantiate', expect: 'module instantiates; missing capability is refused, not ignored' },
      ],
      notes: ['WASI capabilities are granted per preopen; no sockets unless the policy allowlist is non-empty'],
    };
  },
};

const cliAdapter: ToolAdapter = {
  kind: 'cli',
  accepts: (manifest) =>
    manifest.source.digest.startsWith('sha256:')
      ? { ok: true }
      : { ok: false, reason: 'a CLI binary must be pinned by sha256 digest of the release artifact' },
  plan: (manifest) => {
    const dir = sandboxPath(manifest);
    return {
      kind: 'cli',
      toolId: manifest.id,
      artifactDigest: manifest.source.digest,
      sandboxPath: dir,
      steps: [
        {
          op: 'fetch',
          command: ['curl', '-fsSL', '-o', `${dir}/tool`, manifest.source.url],
          expectation: 'release artifact is pinned, not "latest"',
          timeoutMs: 120_000,
        },
        { op: 'verify', command: ['sha256sum', `${dir}/tool`], expectation: `prints ${manifest.source.digest}`, timeoutMs: 10_000 },
        { op: 'probe', command: [`${dir}/tool`, '--version'], expectation: 'reports the manifest version', timeoutMs: 20_000 },
      ],
      probes: [
        { name: 'digest', expect: manifest.source.digest },
        { name: 'version', expect: `stdout contains ${manifest.version}` },
      ],
      notes: ['runs inside bubblewrap/firejail with a read-only root and one writable workspace'],
    };
  },
};

const npmAdapter: ToolAdapter = {
  kind: 'npm',
  accepts: (manifest) =>
    /^sha512-/.test(manifest.source.digest) || /^sha256:/.test(manifest.source.digest)
      ? { ok: true }
      : { ok: false, reason: 'an npm package must carry the registry integrity hash (sha512) or a sha256 of the tarball' },
  plan: (manifest) => {
    const dir = sandboxPath(manifest);
    const pkg = `${manifest.name}@${manifest.version}`;
    return {
      kind: 'npm',
      toolId: manifest.id,
      artifactDigest: manifest.source.digest,
      sandboxPath: dir,
      steps: [
        { op: 'install', command: ['npm', 'ci', '--ignore-scripts', '--omit=dev'], expectation: 'lockfile installs with ignore-scripts', timeoutMs: 300_000 },
        { op: 'verify', command: ['npm', 'ls', '--json', '--depth=0'], expectation: 'installed tree matches the lockfile', timeoutMs: 30_000 },
        { op: 'probe', command: ['node', '-e', `require.resolve(${JSON.stringify(pkg)})`], expectation: 'package resolves inside the sandbox', timeoutMs: 20_000 },
      ],
      probes: [
        { name: 'integrity', expect: manifest.source.digest },
        { name: 'install-scripts', expect: 'no lifecycle script ran (--ignore-scripts)' },
      ],
      notes: ['postinstall scripts are disabled by default; enabling one is a reviewed exception'],
    };
  },
};

const pypiAdapter: ToolAdapter = {
  kind: 'pypi',
  accepts: (manifest) =>
    /^sha256:/.test(manifest.source.digest)
      ? { ok: true }
      : { ok: false, reason: 'a Python package must be pinned by wheel digest' },
  plan: (manifest) => {
    const dir = sandboxPath(manifest);
    return {
      kind: 'pypi',
      toolId: manifest.id,
      artifactDigest: manifest.source.digest,
      sandboxPath: dir,
      steps: [
        { op: 'fetch', command: ['pip', 'download', '--no-deps', '-d', dir, `${manifest.name}==${manifest.version}`], expectation: 'wheel is downloaded, not resolved at runtime', timeoutMs: 120_000 },
        { op: 'verify', command: ['sha256sum', `${dir}/*.whl`], expectation: `prints ${manifest.source.digest}`, timeoutMs: 10_000 },
        { op: 'install', command: ['python3', '-m', 'venv', `${dir}/venv`], expectation: 'isolated venv, not the host interpreter', timeoutMs: 120_000 },
        { op: 'install', command: [`${dir}/venv/bin/pip`, 'install', '--require-hashes', `${manifest.name}==${manifest.version}`], expectation: 'hashes are required, not optional', timeoutMs: 300_000 },
        { op: 'probe', command: [`${dir}/venv/bin/python`, '-c', `import ${manifest.name.replace(/[-.]/g, '_')}`], expectation: 'module imports inside the venv', timeoutMs: 30_000 },
      ],
      probes: [
        { name: 'hash', expect: manifest.source.digest },
        { name: 'venv', expect: 'no package installs into the host site-packages' },
      ],
      notes: ['`--require-hashes` is mandatory; a dependency without a hash blocks the install'],
    };
  },
};

const mcpAdapter: ToolAdapter = {
  kind: 'mcp',
  accepts: (manifest) =>
    manifest.capabilities.length > 0
      ? { ok: true }
      : { ok: false, reason: 'an MCP server must declare at least one capability contract' },
  plan: (manifest) => {
    const dir = sandboxPath(manifest);
    return {
      kind: 'mcp',
      toolId: manifest.id,
      artifactDigest: manifest.source.digest,
      sandboxPath: dir,
      steps: [
        { op: 'fetch', command: ['curl', '-fsSL', '-o', `${dir}/server.json`, manifest.source.url], expectation: 'server artifact is pinned by digest', timeoutMs: 120_000 },
        { op: 'verify', command: ['sha256sum', `${dir}/server.json`], expectation: `prints ${manifest.source.digest}`, timeoutMs: 10_000 },
        { op: 'run', command: ['mcp-run', '--stdio', '--sandbox', dir, `${dir}/server.json`], expectation: 'server speaks MCP over stdio inside the sandbox', timeoutMs: 60_000 },
        { op: 'probe', command: ['mcp-probe', '--list-tools'], expectation: 'advertised tools are a subset of the declared capabilities', timeoutMs: 30_000 },
      ],
      probes: [
        { name: 'declared-vs-advertised', expect: 'every advertised tool maps to a declared capability; extras are refused' },
        { name: 'tool-call', expect: 'one call per capability validated against its output contract' },
      ],
      notes: ['a tool the server advertises but the manifest does not declare is refused, not silently allowed'],
    };
  },
};

const httpOpenApiAdapter: ToolAdapter = {
  kind: 'http-openapi',
  accepts: (manifest) => {
    const isUrl = /^https:\/\//.test(manifest.source.url);
    return isUrl ? { ok: true } : { ok: false, reason: 'an HTTP API must be reached over https' };
  },
  plan: (manifest) => {
    const dir = sandboxPath(manifest);
    return {
      kind: 'http-openapi',
      toolId: manifest.id,
      artifactDigest: manifest.source.digest,
      sandboxPath: dir,
      steps: [
        { op: 'fetch', command: ['curl', '-fsSL', '-o', `${dir}/openapi.json`, manifest.source.url], expectation: 'spec fetched over TLS', timeoutMs: 60_000 },
        { op: 'verify', command: ['npx', '@redocly/cli', 'lint', `${dir}/openapi.json`], expectation: 'spec lints clean and its version matches the manifest', timeoutMs: 120_000 },
        { op: 'probe', command: ['curl', '-fsS', '-o', '/dev/null', '-w', '%{http_code}', `${new URL(manifest.source.url).origin}/healthz`], expectation: 'health endpoint answers 2xx', timeoutMs: 30_000 },
      ],
      probes: [
        { name: 'spec-hash', expect: manifest.source.digest },
        { name: 'operations-subset', expect: 'operations used are declared in the spec; undeclared calls are refused' },
      ],
      notes: ['no credential leaves the caller unless the manifest declares the secret and policy grants it'],
    };
  },
};

const connectorAdapter: ToolAdapter = {
  kind: 'connector',
  accepts: (manifest) =>
    manifest.capabilities.length > 0 ? { ok: true } : { ok: false, reason: 'a connector needs at least one capability contract' },
  plan: (manifest) => ({
    kind: 'connector',
    toolId: manifest.id,
    artifactDigest: manifest.source.digest,
    sandboxPath: sandboxPath(manifest),
    steps: [
      { op: 'verify', command: ['node', 'scripts/contract-check.mjs', manifest.id], expectation: 'input and output contracts parse and are versioned', timeoutMs: 60_000 },
      { op: 'probe', command: ['node', 'scripts/contract-check.mjs', '--sample', manifest.id], expectation: 'a sample round-trip validates against both contracts', timeoutMs: 60_000 },
    ],
    probes: [
      { name: 'contract-version', expect: 'contract version is declared and immutable once used' },
      { name: 'sample-roundtrip', expect: 'sample input produces schema-valid output' },
    ],
    notes: ['connectors carry no vendor SDK inside the domain; the adapter translates at the boundary'],
  }),
};

const ADAPTERS: Record<ToolKind, ToolAdapter> = {
  'oci-image': ociAdapter,
  wasm: wasmAdapter,
  cli: cliAdapter,
  npm: npmAdapter,
  pypi: pypiAdapter,
  mcp: mcpAdapter,
  'http-openapi': httpOpenApiAdapter,
  connector: connectorAdapter,
};

export function adapterFor(manifest: ToolManifest): ToolAdapter {
  const adapter = ADAPTERS[manifest.kind];
  if (!adapter) throw new AdapterError(`no adapter for kind ${manifest.kind}`, manifest.kind);
  return adapter;
}

export function planInstall(manifest: ToolManifest, isolation?: IsolationProfile): InstallPlan {
  const adapter = adapterFor(manifest);
  const verdict = adapter.accepts(manifest);
  if (!verdict.ok) throw new AdapterError(`${manifest.id}: ${verdict.reason}`, manifest.kind);
  const plan = adapter.plan(manifest, isolation);
  // A plan whose commands do not mention the artifact digest is not a
  // verifiable plan; the runner would have no way to prove what it installed.
  if (!plan.steps.some((step) => step.op === 'verify')) {
    throw new AdapterError(`${manifest.id}: adapter produced no verification step`, manifest.kind);
  }
  return plan;
}

export function supportedKinds(): ToolKind[] {
  return Object.keys(ADAPTERS) as ToolKind[];
}
