/**
 * Production posture of the control plane fails closed (directive §9 Tools):
 * - no start without durable state (STATE_DIR): an in-memory plane restarts
 *   with the kill switch released and the audit chain gone;
 * - no dispatch to a runner that does not attest, BEFORE the run, the
 *   production posture and the boundary the tool's tier needs — the
 *   after-the-fact enforcement check cannot undo a tool that already ran;
 * - machine evidence only from the pipeline credential, configured from the
 *   environment the runbook documents (EVIDENCE_TOKEN / EVIDENCE_ISSUERS).
 */
import { describe, expect, it } from 'vitest';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createToolPlane, evidencePipelineFromEnv, productionDispatchGap } from '../src/server.js';
import type { Executor, RunnerCapabilities } from '../src/orchestrator.js';
import type { Enforcement } from '../src/runner/tiers.js';
import { manifest } from './fixtures.js';
import { ADMIN, carol, fakeRunner, promote, start } from './control-harness.js';

const dir = () => mkdtempSync(join(tmpdir(), 'plane-'));
const SANDBOXED: Enforcement = { runner: 'sandbox', level: 'namespace-sandbox', seccomp: 'sha256:' + 'a'.repeat(64), cgroup: true, network: 'none' };

/** fakeRunner, but returning a real attestation so a permitted run can verify. */
function attestingRunner() {
  const runner = fakeRunner();
  const inner = runner.executor.execute.bind(runner.executor);
  runner.executor.execute = async (input) => ({ ...(await inner(input)), enforcement: SANDBOXED });
  runner.caps.production = true;
  return runner;
}

async function runOnce(runner: ReturnType<typeof fakeRunner>) {
  const { plane, call, planFor } = await start({ production: true, stateDir: dir(), evidenceStoreOptOut: true }, runner);
  promote(plane.registry, plane.ledger, manifest());
  const r = await call(`/v1/plans/${await planFor()}/runs`, { body: {}, as: carol });
  return r;
}

describe('production start refusals', () => {
  it('refuses to start without STATE_DIR', async () => {
    const { coreIdentity, toolAccess } = (await start()).plane.options as Required<Parameters<typeof createToolPlane>[0]>;
    expect(() => createToolPlane({ adminToken: ADMIN, production: true, coreIdentity, toolAccess })).toThrow(/production requires STATE_DIR/);
    expect(() => createToolPlane({ adminToken: ADMIN, production: true, coreIdentity, toolAccess, stateDir: dir(), evidenceStoreOptOut: true })).not.toThrow();
  });

  it('refuses an executor that cannot report its capabilities', async () => {
    const { coreIdentity, toolAccess } = (await start()).plane.options as Required<Parameters<typeof createToolPlane>[0]>;
    const blind: Executor = { async execute() { throw new Error('must not be called'); } };
    expect(() => createToolPlane({ adminToken: ADMIN, production: true, coreIdentity, toolAccess, stateDir: dir(), evidenceStoreOptOut: true, executor: blind })).toThrow(/reports its capabilities/);
  });

  it('refuses an evidence token equal to the admin token', () => {
    expect(() => createToolPlane({ adminToken: ADMIN, evidenceToken: ADMIN })).toThrow(/must differ/);
  });
});

describe('production dispatch preflight (nothing reaches a runner that cannot meet the tier)', () => {
  it('a non-production runner never receives the tool', async () => {
    const runner = fakeRunner(); // caps.production === false (e.g. RUNNER_ALLOW_UNISOLATED dev runner)
    const r = await runOnce(runner);
    expect(r.status).toBe(409);
    expect(runner.calls).toEqual([]);
    expect(JSON.stringify(r.body.run.steps[0].attempts)).toMatch(/refused before dispatch: runner fake is not in production posture/);
  });

  it('a runner whose tier boundary is "none" never receives the tool', async () => {
    const runner = attestingRunner();
    for (const risk of ['low', 'medium', 'high'] as const) runner.caps.tiers[risk] = { runs: true, boundary: 'none' };
    const r = await runOnce(runner);
    expect(r.status).toBe(409);
    expect(runner.calls).toEqual([]);
    expect(JSON.stringify(r.body.run.steps[0].attempts)).toMatch(/requires namespace-sandbox or vm; runner fake offers none/);
  });

  it('unreachable capabilities refuse the dispatch (fail closed)', async () => {
    const runner = attestingRunner();
    runner.executor.capabilities = async () => { throw new Error('ECONNREFUSED'); };
    const r = await runOnce(runner);
    expect(r.status).toBe(409);
    expect(runner.calls).toEqual([]);
    expect(JSON.stringify(r.body.run.steps[0].attempts)).toMatch(/runner capabilities unavailable \(ECONNREFUSED\)/);
  });

  it('a runner with its own kill switch engaged never receives the tool', async () => {
    const runner = attestingRunner();
    (runner.caps as RunnerCapabilities).killSwitch = { engaged: true, reason: 'host incident' };
    const r = await runOnce(runner);
    expect(r.status).toBe(409);
    expect(runner.calls).toEqual([]);
  });

  it('a production runner that meets the tier runs the tool and the run verifies', async () => {
    const runner = attestingRunner();
    const r = await runOnce(runner);
    expect(runner.calls).toEqual(['acme/extractor']);
    expect(r.status).toBe(200);
    expect(r.body.run.status).toBe('verified');
  });

  it('productionDispatchGap: critical needs a vm boundary', () => {
    const caps: RunnerCapabilities = {
      runner: 'r',
      production: true,
      tiers: {
        low: { runs: true, boundary: 'namespace-sandbox' },
        medium: { runs: true, boundary: 'namespace-sandbox' },
        high: { runs: true, boundary: 'vm' },
        critical: { runs: true, boundary: 'namespace-sandbox' },
      },
    };
    expect(productionDispatchGap(caps, 'low')).toBeNull();
    expect(productionDispatchGap(caps, 'high')).toBeNull();
    expect(productionDispatchGap(caps, 'critical')).toMatch(/critical requires vm/);
    expect(productionDispatchGap({ ...caps, tiers: { ...caps.tiers, critical: { runs: false, boundary: null, reason: 'no VM' } } }, 'critical')).toMatch(/refuses critical: no VM/);
  });
});

describe('ingestion pipeline credential from the environment', () => {
  it('unset: no pipeline (machine evidence refused over HTTP)', () => {
    expect(evidencePipelineFromEnv({})).toEqual({});
  });
  it('token and issuers: both passed through', () => {
    expect(evidencePipelineFromEnv({ EVIDENCE_TOKEN: 'pipeline-token-0123456789', EVIDENCE_ISSUERS: 'scanner:trivy, runner:r-1' })).toEqual({
      evidenceToken: 'pipeline-token-0123456789',
      evidenceIssuers: ['scanner:trivy', 'runner:r-1'],
    });
  });
  it('refuses a token without issuers, issuers without a token, and a reused plane/runner token', () => {
    expect(() => evidencePipelineFromEnv({ EVIDENCE_TOKEN: 'pipeline-token-0123456789' })).toThrow(/without EVIDENCE_ISSUERS/);
    expect(() => evidencePipelineFromEnv({ EVIDENCE_ISSUERS: 'scanner' })).toThrow(/without EVIDENCE_TOKEN/);
    expect(() => evidencePipelineFromEnv({ EVIDENCE_TOKEN: 'same-token-0123456789', EVIDENCE_ISSUERS: 's', TOOL_PLANE_TOKEN: 'same-token-0123456789' })).toThrow(/must not equal TOOL_PLANE_TOKEN/);
    expect(() => evidencePipelineFromEnv({ EVIDENCE_TOKEN: 'same-token-0123456789', EVIDENCE_ISSUERS: 's', RUNNER_TOKEN: 'same-token-0123456789' })).toThrow(/must not equal RUNNER_TOKEN/);
  });
});
