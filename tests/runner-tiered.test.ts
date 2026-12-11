import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import type { IsolationProfile, TaskSpec, ToolManifest, ToolRecord } from '../src/contracts.js';
import { EvidenceLedger } from '../src/evidence.js';
import { Orchestrator, type Executor, type ExecutorResult } from '../src/orchestrator.js';
import { ToolRegistry } from '../src/registry.js';
import { createRunnerServer } from '../src/runner/http.js';
import { runnerFromEnv } from '../src/runner/main.js';
import { runnerClient } from '../src/runner/client.js';
import { sandboxAvailable } from '../src/runner/sandbox.js';
import { createTieredExecutor } from '../src/runner/tiered.js';
import { UNISOLATED, type Enforcement } from '../src/runner/tiers.js';
import { DIGEST, manifest, passingScan } from './fixtures.js';

const SANDBOXED: Enforcement = { runner: 'bubblewrap', level: 'namespace-sandbox', seccomp: `sha256:${'c'.repeat(64)}`, cgroup: true, network: 'none' };
const VM: Enforcement = { runner: 'firecracker', level: 'vm', seccomp: `sha256:${'d'.repeat(64)}`, cgroup: true, network: 'none' };

const profile = (risk: IsolationProfile['risk']): IsolationProfile => ({
  risk,
  memoryMb: 256,
  cpus: 1,
  pids: 64,
  network: 'none',
  networkAllowlist: [],
  filesystem: 'read-only',
  secrets: [],
  requiresHumanApproval: false,
  internalOnly: false,
  reasons: [],
});

function fixed(enforcement: Enforcement | undefined, seen: string[] = [], name = 'x'): Executor {
  return {
    async execute(): Promise<ExecutorResult> {
      seen.push(name);
      return { ok: true, output: { text: 'a', length: 1 }, detail: 'completed', measuredDigest: DIGEST, durationMs: 1, ...(enforcement ? { enforcement } : {}) };
    },
  };
}

const request = (risk: IsolationProfile['risk']) => ({
  runId: 'r',
  tool: { manifest: manifest(), state: 'available', evidenceIds: [], history: [] } as ToolRecord,
  isolation: profile(risk),
  capability: 'text.extract',
  input: { text: 'a' },
  timeoutMs: 1000,
  signal: new AbortController().signal,
});

describe('tier router', () => {
  it('refuses critical tools when no VM runner is configured, and never sends them to the sandbox', async () => {
    const seen: string[] = [];
    const exec = createTieredExecutor({ sandbox: fixed(SANDBOXED, seen, 'sandbox') });
    const r = await exec.execute(request('critical'));
    expect(r.ok).toBe(false);
    expect(r.detail).toMatch(/critical-risk tools require a VM runner and none is configured; not executed/);
    expect(seen).toEqual([]);
  });

  it('routes critical tools to the VM runner and the rest to the sandbox', async () => {
    const seen: string[] = [];
    const exec = createTieredExecutor({ sandbox: fixed(SANDBOXED, seen, 'sandbox'), vm: fixed(VM, seen, 'vm') });
    expect((await exec.execute(request('critical'))).ok).toBe(true);
    expect((await exec.execute(request('high'))).ok).toBe(true);
    expect(seen).toEqual(['vm', 'sandbox']);
  });

  it('discards a result whose attested boundary is below the tier', async () => {
    const exec = createTieredExecutor({ sandbox: fixed(UNISOLATED), vm: fixed(SANDBOXED) });
    const low = await exec.execute(request('low'));
    expect(low).toMatchObject({ ok: false, output: undefined });
    expect(low.detail).toMatch(/enforcement below the low tier/);
    expect((await exec.execute(request('critical'))).detail).toMatch(/requires a vm boundary/);
    const noAttestation = await createTieredExecutor({ sandbox: fixed(undefined) }).execute(request('medium'));
    expect(noAttestation.detail).toMatch(/attested no enforcement/);
  });

  it('in production requires cgroups for the low tier too', async () => {
    const exec = createTieredExecutor({ sandbox: fixed({ ...SANDBOXED, cgroup: false }), production: true });
    expect((await exec.execute(request('low'))).detail).toMatch(/cgroup/);
  });
});

function promote(registry: ToolRegistry, ledger: EvidenceLedger, item: ToolManifest): void {
  registry.register(item);
  const s = item.id;
  const d = item.source.digest;
  const ids = (['source-identified', 'scan', 'install', 'healthcheck'] as const).map((kind) => ledger.append({ kind, phase: 'verified', subject: s, artifactDigest: d, issuer: 'test' }).id);
  registry.transition({ id: s, to: 'scanning', evidenceId: ids[0]!, actor: 'test' });
  registry.transition({ id: s, to: 'accepted', evidenceId: ids[1]!, actor: 'test', scan: passingScan });
  registry.transition({ id: s, to: 'installed', evidenceId: ids[2]!, actor: 'test' });
  registry.transition({ id: s, to: 'available', evidenceId: ids[3]!, actor: 'test' });
}

const task: TaskSpec = { id: 't', goal: 'extract', steps: [{ capability: 'text.extract', input: { text: 'hello' } }] };

describe('orchestrator verifies runner enforcement when required', () => {
  it('refuses to verify a run from an unisolated runner in production', async () => {
    const ledger = new EvidenceLedger();
    const registry = new ToolRegistry(ledger);
    promote(registry, ledger, manifest());
    const orchestrator = new Orchestrator({ registry, ledger, executor: fixed(UNISOLATED), requireEnforcement: { production: true } });
    const run = await orchestrator.run(orchestrator.plan(task));
    expect(run.status).toBe('failed');
    expect(run.steps[0]!.attempts[0]).toMatchObject({ outcome: 'refused', detail: expect.stringMatching(/enforcement below the low tier/) });
  });

  it('verifies an enforced run and records the attestation and facts in evidence', async () => {
    const ledger = new EvidenceLedger();
    const registry = new ToolRegistry(ledger);
    promote(registry, ledger, manifest());
    const exec: Executor = {
      async execute() {
        return { ok: true, output: { text: 'a', length: 1 }, detail: 'completed', measuredDigest: DIGEST, durationMs: 1, enforcement: SANDBOXED, facts: { cgroup: { oomKills: 0 } } };
      },
    };
    const orchestrator = new Orchestrator({ registry, ledger, executor: exec, requireEnforcement: { production: true } });
    const run = await orchestrator.run(orchestrator.plan(task));
    expect(run.status).toBe('verified');
    const ev = ledger.all().find((e) => e.kind === 'execution')!;
    expect(ev.payload).toMatchObject({ risk: 'low', enforcement: SANDBOXED, facts: { cgroup: { oomKills: 0 } } });
  });
});

describe('runner client and HTTP surface carry attestation and correlation id', () => {
  it('round-trips enforcement, facts and x-correlation-id', async () => {
    let seenCorrelation: string | undefined;
    const executor: Executor = {
      async execute({ correlationId }) {
        seenCorrelation = correlationId;
        return { ok: true, output: 1, detail: 'completed', measuredDigest: DIGEST, durationMs: 1, enforcement: SANDBOXED, facts: { egress: [] } };
      },
    };
    const { server } = createRunnerServer({ token: 't'.repeat(20), executor });
    await new Promise<void>((r) => server.listen(0, '127.0.0.1', () => r()));
    const url = `http://127.0.0.1:${(server.address() as { port: number }).port}`;
    try {
      const client = runnerClient({ url, token: 't'.repeat(20) });
      const r = await client.execute({ ...request('low'), correlationId: 'corr-1:a.b' });
      expect(r).toMatchObject({ ok: true, enforcement: SANDBOXED, facts: { egress: [] } });
      expect(seenCorrelation).toBe('corr-1:a.b');
      await client.execute({ ...request('low'), correlationId: 'bad value with spaces' });
      expect(seenCorrelation).toBeUndefined();
    } finally {
      server.close();
    }
  });

  it('reports an unreachable runner as a failure, not a throw', async () => {
    const r = await runnerClient({ url: 'http://127.0.0.1:1' }).execute(request('low'));
    expect(r.ok).toBe(false);
    expect(r.detail).toMatch(/runner unreachable/);
  });
});

describe('runner entry point production posture', () => {
  const file = (): string => {
    const dir = mkdtempSync(join(tmpdir(), 'wasla-main-'));
    const f = join(dir, 'commands.json');
    writeFileSync(f, JSON.stringify({ 'acme/echo': { artifactPath: '/tmp/y.js', interpreter: process.execPath } }));
    return f;
  };

  it('refuses RUNNER_ALLOW_UNISOLATED in production', () => {
    expect(() => runnerFromEnv({ RUNNER_TOKEN: 'x'.repeat(20), RUNNER_COMMANDS_FILE: file(), NODE_ENV: 'production', RUNNER_ALLOW_UNISOLATED: '1' })).toThrow(/refused in production/);
    expect(() => runnerFromEnv({ RUNNER_TOKEN: 'x'.repeat(20), RUNNER_COMMANDS_FILE: file(), RUNNER_PRODUCTION: '1', RUNNER_ALLOW_UNISOLATED: '1' })).toThrow(/refused in production/);
  });

  it.runIf(sandboxAvailable())('refuses to start in production without a usable cgroup delegation', () => {
    expect(() => runnerFromEnv({ RUNNER_TOKEN: 'x'.repeat(20), RUNNER_COMMANDS_FILE: file(), RUNNER_PRODUCTION: '1' })).toThrow(/requires delegated cgroup v2/);
    expect(() =>
      runnerFromEnv({ RUNNER_TOKEN: 'x'.repeat(20), RUNNER_COMMANDS_FILE: file(), RUNNER_PRODUCTION: '1', RUNNER_CGROUP_PARENT: '/sys/fs/cgroup/does-not-exist-wasla' }),
    ).toThrow(/requires delegated cgroup v2/);
  });

  it.runIf(sandboxAvailable() && Boolean(process.env.WASLA_CGROUP_PARENT))('starts a production runner with a delegated cgroup and reports the VM route', () => {
    const r = runnerFromEnv({
      RUNNER_TOKEN: 'x'.repeat(20),
      RUNNER_COMMANDS_FILE: file(),
      RUNNER_PRODUCTION: '1',
      RUNNER_CGROUP_PARENT: process.env.WASLA_CGROUP_PARENT,
      RUNNER_VM_URL: 'http://127.0.0.1:1',
    });
    expect(r).toMatchObject({ mode: 'sandbox', production: true, vm: true });
  });
});
