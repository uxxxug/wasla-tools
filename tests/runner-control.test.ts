/**
 * Runner-side control surface: per-run cancel, the runner's own kill-switch
 * latch, capability reports, and the client the control plane uses for them.
 */
import type { AddressInfo } from 'node:net';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createRunnerServer } from '../src/runner/http.js';
import { parseRunnerCapabilities, runnerClient } from '../src/runner/client.js';
import { createTieredExecutor } from '../src/runner/tiered.js';
import { sandboxCapabilities } from '../src/runner/sandbox.js';
import { createVMExecutor } from '../src/runner/vm/backend.js';
import type { Executor, RunnerCapabilities } from '../src/orchestrator.js';
import type { IsolationProfile, ToolRecord } from '../src/contracts.js';

const TOKEN = 'runner-control-token-0123456789';
const DIGEST = `sha256:${'a'.repeat(64)}`;
const isolation: IsolationProfile = { risk: 'low', memoryMb: 64, cpus: 1, pids: 16, network: 'none', networkAllowlist: [], filesystem: 'read-only', secrets: [], requiresHumanApproval: false, internalOnly: false, reasons: [] };

const aborted: string[] = [];
const executor: Executor = {
  async execute(input) {
    if (input.capability === 'wait') {
      await new Promise<void>((resolve) => {
        input.signal.addEventListener('abort', () => {
          aborted.push(input.runId);
          resolve();
        });
        setTimeout(resolve, 5_000).unref();
      });
      if (input.signal.aborted) return { ok: false, detail: 'killed', measuredDigest: '', durationMs: 1 };
    }
    return { ok: true, output: 1, detail: 'completed', measuredDigest: DIGEST, durationMs: 1 };
  },
};

const caps: Omit<RunnerCapabilities, 'killSwitch'> = {
  runner: 'test',
  production: false,
  tiers: {
    low: { runs: true, boundary: 'namespace-sandbox' },
    medium: { runs: true, boundary: 'namespace-sandbox' },
    high: { runs: true, boundary: 'namespace-sandbox' },
    critical: { runs: false, boundary: null, reason: 'no vm' },
  },
};
const hookCalls: Array<[boolean, string]> = [];
let hookFails = false;
const runner = createRunnerServer({
  token: TOKEN,
  executor,
  capabilities: () => caps,
  onKillSwitch: (engaged, reason) => {
    hookCalls.push([engaged, reason]);
    if (hookFails) throw new Error('vm host unreachable');
  },
});
let base = '';
beforeAll(async () => {
  await new Promise<void>((resolve) => runner.server.listen(0, '127.0.0.1', resolve));
  base = `http://127.0.0.1:${(runner.server.address() as AddressInfo).port}`;
});
afterAll(() => new Promise<void>((resolve) => runner.server.close(() => resolve())));

const tool = { manifest: { id: 'acme/t', source: { digest: DIGEST } }, state: 'available', evidenceIds: [], history: [] } as unknown as ToolRecord;
const client = () => runnerClient({ url: base, token: TOKEN });
const exec = (runId: string, capability = 'wait', signal = new AbortController().signal) =>
  client().execute({ runId, tool, isolation, capability, input: {}, timeoutMs: 10_000, signal });

async function raw(path: string, init: { method?: string; body?: unknown; token?: string | null } = {}) {
  const response = await fetch(`${base}${path}`, {
    method: init.method ?? 'POST',
    headers: { 'content-type': 'application/json', ...(init.token === null ? {} : { authorization: `Bearer ${init.token ?? TOKEN}` }) },
    ...(init.body === undefined ? {} : { body: JSON.stringify(init.body) }),
  });
  return { status: response.status, body: (await response.json()) as Record<string, any> };
}

async function until(check: () => boolean): Promise<void> {
  const end = Date.now() + 3000;
  while (!check()) {
    if (Date.now() > end) throw new Error('timeout');
    await new Promise((r) => setTimeout(r, 5));
  }
}

describe('runner control endpoints', () => {
  it('requires the runner token on every control route', async () => {
    expect((await raw('/v1/runs/r/cancel', { body: {}, token: null })).status).toBe(401);
    expect((await raw('/v1/kill-switch', { body: { engaged: true, reason: 'x' }, token: 'wrong-token-0123456789' })).status).toBe(401);
    expect((await raw('/v1/capabilities', { method: 'GET', token: null })).status).toBe(401);
  });

  it('cancels exactly the named run', async () => {
    const pending = exec('run-cancel-me');
    const other = exec('run-keep-me');
    await until(() => true);
    await new Promise((r) => setTimeout(r, 50));
    await expect(client().cancel('run-cancel-me')).resolves.toBe(true);
    const result = await pending;
    expect(result.ok).toBe(false);
    expect(aborted).toEqual(['run-cancel-me']);
    await expect(client().cancel('run-unknown')).resolves.toBe(false);
    await client().cancel('run-keep-me');
    await other;
  });

  it('refuses a second concurrent execution of the same run id', async () => {
    const first = exec('run-dup');
    await new Promise((r) => setTimeout(r, 50));
    const second = await exec('run-dup', 'fast');
    expect(second).toMatchObject({ ok: false });
    expect(second.detail).toMatch(/already executing/);
    await client().cancel('run-dup');
    await first;
  });

  it('latches: aborts live executions, refuses new ones with 423, forwards to the hook, until released', async () => {
    aborted.length = 0;
    const live = exec('run-live');
    await new Promise((r) => setTimeout(r, 50));
    await client().killSwitch(true, 'incident 42');
    expect((await live).ok).toBe(false);
    expect(aborted).toEqual(['run-live']);
    expect(hookCalls.at(-1)).toEqual([true, 'incident 42']);
    expect(runner.killSwitch()).toEqual({ engaged: true, reason: 'incident 42' });

    const refused = await raw('/v1/execute', { body: { runId: 'run-new', toolId: 'acme/t', capability: 'fast', input: {}, isolation, timeoutMs: 1000, expectedDigest: DIGEST } });
    expect(refused.status).toBe(423);
    expect(refused.body.detail).toMatch(/kill switch engaged/);
    expect((await client().capabilities()).killSwitch).toEqual({ engaged: true, reason: 'incident 42' });

    await client().killSwitch(false, 'resolved');
    expect((await exec('run-after', 'fast')).ok).toBe(true);
  });

  it('reports a hook failure (502) so the control plane knows the VM host was not latched', async () => {
    hookFails = true;
    await expect(client().killSwitch(true, 'drill')).rejects.toThrow(/502.*vm host unreachable/);
    hookFails = false;
    await client().killSwitch(false, 'drill over');
  });

  it('validates kill-switch requests and run ids', async () => {
    expect((await raw('/v1/kill-switch', { body: { engaged: 'yes', reason: 'x' } })).status).toBe(400);
    expect((await raw('/v1/kill-switch', { body: { engaged: true } })).status).toBe(400);
    expect((await raw('/v1/runs/bad%20id/cancel', { body: {} })).status).toBe(400);
  });

  it('serves capabilities and the client validates their shape', async () => {
    const got = await client().capabilities();
    expect(got).toMatchObject({ runner: 'test', killSwitch: { engaged: false }, tiers: { critical: { runs: false, boundary: null } } });
    expect(() => parseRunnerCapabilities({ runner: 'x', production: false, killSwitch: { engaged: false }, tiers: {} })).toThrow(/low/);
    expect(() => parseRunnerCapabilities({ runner: 'x', production: false, killSwitch: { engaged: false }, tiers: { ...caps.tiers, high: { runs: 'yes', boundary: 'vm' } } })).toThrow(/high/);
    expect(() => parseRunnerCapabilities({ ...caps, killSwitch: { engaged: false }, tiers: { ...caps.tiers, low: { runs: true, boundary: 'container' } } })).toThrow(/low/);
  });

  it('answers 501 when a runner reports no capabilities', async () => {
    const bare = createRunnerServer({ token: TOKEN, executor });
    await new Promise<void>((resolve) => bare.server.listen(0, '127.0.0.1', resolve));
    const url = `http://127.0.0.1:${(bare.server.address() as AddressInfo).port}`;
    await expect(runnerClient({ url, token: TOKEN }).capabilities()).rejects.toThrow(/501/);
    await new Promise<void>((resolve) => bare.server.close(() => resolve()));
  });
});

describe('capability reports never overstate isolation', () => {
  const probeOk = { ok: true as const, io: { ok: true as const } } as never;
  it('sandbox: critical is never run; tiers needing cgroups/seccomp are refused without them', () => {
    const full = sandboxCapabilities({ production: true, seccomp: true, cgroup: probeOk, requireVmForCritical: true, egress: true, ioRequired: false });
    expect(full.tiers.low).toEqual({ runs: true, boundary: 'namespace-sandbox' });
    expect(full.tiers.critical).toMatchObject({ runs: false, boundary: null });
    const noCgroup = sandboxCapabilities({ production: false, seccomp: true, cgroup: { ok: false, reason: 'not delegated' } as never, requireVmForCritical: true, egress: false, ioRequired: false });
    expect(noCgroup.tiers.low.runs).toBe(true);
    expect(noCgroup.tiers.medium).toMatchObject({ runs: false, reason: expect.stringMatching(/cgroup.*not delegated/) });
    const prodNoCgroup = sandboxCapabilities({ production: true, seccomp: true, cgroup: { ok: false, reason: 'not delegated' } as never, requireVmForCritical: true, egress: false, ioRequired: false });
    expect(prodNoCgroup.tiers.low.runs).toBe(false);
    const noSeccomp = sandboxCapabilities({ production: false, seccomp: false, cgroup: probeOk, requireVmForCritical: true, egress: false, ioRequired: false });
    expect(Object.values(noSeccomp.tiers).every((t) => !t.runs)).toBe(true);
  });

  it('tiered: critical only when a reachable VM runner says it runs critical in a VM', async () => {
    const sandbox = Object.assign({ execute: executor.execute }, { capabilities: async () => caps });
    const none = await createTieredExecutor({ sandbox }).capabilities();
    expect(none.tiers.critical.reason).toMatch(/none is configured/);
    const unreachable = await createTieredExecutor({ sandbox, vm: runnerClient({ url: 'http://127.0.0.1:1', token: TOKEN, controlTimeoutMs: 500 }) }).capabilities();
    expect(unreachable.tiers.critical).toMatchObject({ runs: false, reason: expect.stringMatching(/unreachable/) });
    const notVm = await createTieredExecutor({ sandbox, vm: { execute: executor.execute, capabilities: async () => ({ ...caps, tiers: { ...caps.tiers, critical: { runs: true, boundary: 'namespace-sandbox' } } }) } }).capabilities();
    expect(notVm.tiers.critical.runs).toBe(false);
    const vm = await createTieredExecutor({ sandbox, vm: { execute: executor.execute, capabilities: async () => ({ ...caps, tiers: { ...caps.tiers, critical: { runs: true, boundary: 'vm' } } }) } }).capabilities();
    expect(vm.tiers.critical).toEqual({ runs: true, boundary: 'vm' });
    expect(vm.tiers.low).toEqual(caps.tiers.low);
  });

  it('vm executor: no backend or an unavailable backend runs nothing', async () => {
    expect(Object.values((await createVMExecutor().capabilities()).tiers).every((t) => !t.runs)).toBe(true);
    const down = createVMExecutor({ backend: { name: 'firecracker', capability: async () => ({ backend: 'firecracker', available: false, kvm: false, reason: 'kvm-unavailable' }), execute: async () => { throw new Error('unused'); } } });
    const report = await down.capabilities();
    expect(report.tiers.critical).toMatchObject({ runs: false, reason: expect.stringMatching(/kvm-unavailable/) });
    expect(report.details).toMatchObject({ kvm: false });
  });
});
