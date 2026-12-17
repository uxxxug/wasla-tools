/**
 * Control plane around execution, end to end over HTTP: Core-decided tool
 * permissions, human approvals, the kill switch, run cancellation,
 * capabilities and the audit log. Core is faked at the function boundary
 * (`coreIdentity`, `toolAccess`); the HTTP clients for those are tested
 * against a real socket in identity.test.ts.
 */
import { afterEach, describe, expect, it } from 'vitest';
import type { AddressInfo } from 'node:net';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createToolPlane, CORE_SESSION_HEADER, type ServerOptions } from '../src/server.js';
import { IdentityUnavailable, type CorePrincipal, type ToolAccessChecker, type ToolPermission } from '../src/identity.js';
import type { Executor, RunnerCapabilities } from '../src/orchestrator.js';
import type { ToolManifest } from '../src/contracts.js';
import type { EvidenceLedger } from '../src/evidence.js';
import type { ToolRegistry } from '../src/registry.js';
import { manifest, passingScan } from './fixtures.js';

const ADMIN = 'control-admin-token-0123456789';

const uuid = (n: number, k = 0) => `${String(n).padStart(8, '0')}-${String(k).padStart(4, '0')}-4000-8000-000000000000`;

interface Person {
  token: string;
  principal: CorePrincipal;
  grants: ToolPermission[];
}

function person(n: number, grants: ToolPermission[]): Person {
  return {
    token: `core-session-person-${n}-0123456789`,
    principal: { principal_id: uuid(n, 1), identity_id: uuid(n, 2), session_id: uuid(n, 3), organization_ids: [], roles: ['platform_admin'], permissions: [], service_name: null },
    grants,
  };
}

const alice = person(1, ['tools.execute', 'tools.approve']); // requester
const bob = person(2, ['tools.execute', 'tools.approve']); // approver
const carol = person(3, ['tools.execute']); // may run, may not approve
const dave = person(4, []); // valid session, no tool permission
const people = [alice, bob, carol, dave];

let coreDown = false;
const coreIdentity: ServerOptions['coreIdentity'] = async (credential) => {
  if (coreDown) throw new IdentityUnavailable('status 502');
  return people.find((p) => p.token === credential)?.principal ?? null;
};
const toolChecks: Array<{ permission: ToolPermission; organizationId?: string }> = [];
const toolAccess: ToolAccessChecker = async (credential, request) => {
  if (coreDown) throw new IdentityUnavailable('status 502');
  toolChecks.push({ permission: request.permission, ...(request.organizationId ? { organizationId: request.organizationId } : {}) });
  const p = people.find((x) => x.token === credential);
  return p ? { allowed: p.grants.includes(request.permission), principalId: p.principal.principal_id } : null;
};

type Behaviour = 'ok' | 'hang' | 'slow';
function fakeRunner() {
  const calls: string[] = [];
  const kills: Array<{ engaged: boolean; reason: string }> = [];
  const cancels: string[] = [];
  let behaviour: Behaviour = 'ok';
  let killFails = false;
  const caps: Omit<RunnerCapabilities, 'killSwitch'> = {
    runner: 'fake',
    production: false,
    tiers: {
      low: { runs: true, boundary: 'namespace-sandbox' },
      medium: { runs: true, boundary: 'namespace-sandbox' },
      high: { runs: true, boundary: 'namespace-sandbox' },
      critical: { runs: false, boundary: null, reason: 'critical-risk tools require a VM runner and none is configured' },
    },
  };
  const executor: Executor = {
    async execute({ tool, signal }) {
      calls.push(tool.manifest.id);
      if (behaviour === 'hang') await new Promise(() => {}); // ignores the signal entirely
      if (behaviour === 'slow') {
        await new Promise<void>((resolve) => {
          const t = setTimeout(resolve, 5_000);
          signal.addEventListener('abort', () => {
            clearTimeout(t);
            resolve();
          });
        });
        if (signal.aborted) return { ok: false, detail: 'aborted', measuredDigest: '', durationMs: 1 };
      }
      return { ok: true, output: { text: 'hello', length: 5 }, detail: '', measuredDigest: tool.manifest.source.digest, durationMs: 1 };
    },
    async cancel(runId) {
      cancels.push(runId);
      return true;
    },
    async killSwitch(engaged, reason) {
      if (killFails) throw new Error('runner unreachable');
      kills.push({ engaged, reason });
    },
    async capabilities() {
      return caps;
    },
  };
  return {
    executor,
    calls,
    kills,
    cancels,
    caps,
    set behaviour(b: Behaviour) {
      behaviour = b;
    },
    set killFails(v: boolean) {
      killFails = v;
    },
  };
}

function promote(registry: ToolRegistry, ledger: EvidenceLedger, item: ToolManifest, scan = passingScan): void {
  registry.register(item);
  const subject = item.id;
  const ev = (kind: 'source-identified' | 'scan' | 'install' | 'healthcheck', issuer: string) =>
    ledger.append({ kind, phase: 'verified', subject, artifactDigest: item.source.digest, issuer });
  registry.transition({ id: subject, to: 'scanning', evidenceId: ev('source-identified', 'adapter').id, actor: 'test' });
  registry.transition({ id: subject, to: 'accepted', evidenceId: ev('scan', 'scanner').id, actor: 'test', scan });
  registry.transition({ id: subject, to: 'installed', evidenceId: ev('install', 'runner').id, actor: 'test' });
  registry.transition({ id: subject, to: 'available', evidenceId: ev('healthcheck', 'runner').id, actor: 'test' });
}

/** A secret makes the tool high risk (policy.ts), so it requires human approval. */
const highRisk = (id = 'acme/extractor') => manifest({ id, secrets: [{ name: 'API_TOKEN', required: true, scope: 'acme' }] });

const servers: Array<() => Promise<void>> = [];
afterEach(async () => {
  coreDown = false;
  toolChecks.length = 0;
  while (servers.length) await servers.pop()!();
});

async function start(extra: Partial<ServerOptions> = {}, runner = fakeRunner()) {
  const plane = createToolPlane({ adminToken: ADMIN, coreIdentity, toolAccess, executor: runner.executor, ...extra });
  await new Promise<void>((resolve) => plane.server.listen(0, '127.0.0.1', resolve));
  const base = `http://127.0.0.1:${(plane.server.address() as AddressInfo).port}`;
  servers.push(async () => {
    await new Promise<void>((resolve) => {
      plane.server.close(() => resolve());
      plane.server.closeAllConnections();
    });
  });
  async function call(path: string, init: { method?: string; body?: unknown; as?: Person | null; token?: string } = {}) {
    const response = await fetch(`${base}${path}`, {
      method: init.method ?? (init.body === undefined ? 'GET' : 'POST'),
      headers: {
        'content-type': 'application/json',
        authorization: `Bearer ${init.token ?? ADMIN}`,
        ...(init.as ? { [CORE_SESSION_HEADER]: init.as.token } : {}),
      },
      ...(init.body === undefined ? {} : { body: JSON.stringify(init.body) }),
    });
    return { status: response.status, body: (await response.json()) as Record<string, any> };
  }
  const planFor = async () => (await call('/v1/plans', { body: { id: 't', goal: 'extract', steps: [{ capability: 'text.extract', input: { text: 'hello' } }] } })).body.plan.id as string;
  return { plane, call, runner, planFor };
}

async function waitFor(check: () => Promise<boolean> | boolean, ms = 3000): Promise<void> {
  const until = Date.now() + ms;
  while (!(await check())) {
    if (Date.now() > until) throw new Error('condition not reached');
    await new Promise((r) => setTimeout(r, 10));
  }
}

describe('Core-decided tool permissions (tools.execute)', () => {
  it('runs only for a principal Core says holds tools.execute', async () => {
    const { plane, call, planFor } = await start({ organizationId: uuid(9, 9) });
    promote(plane.registry, plane.ledger, manifest());
    const plan = await planFor();
    expect((await call(`/v1/plans/${plan}/runs`, { body: {}, as: null })).body.error).toBe('CORE_SESSION_REQUIRED');
    const refused = await call(`/v1/plans/${plan}/runs`, { body: {}, as: dave });
    expect(refused.status).toBe(403);
    expect(refused.body.error).toBe('CORE_PERMISSION_MISSING');
    expect(refused.body.message).toMatch(/tools\.execute/);
    const ok = await call(`/v1/plans/${plan}/runs`, { body: {}, as: carol });
    expect(ok.status).toBe(200);
    expect(ok.body.run.initiator.principalId).toBe(carol.principal.principal_id);
    expect(toolChecks).toContainEqual({ permission: 'tools.execute', organizationId: uuid(9, 9) });
  });

  it('fails closed when Core cannot answer (503), and audits the refusal', async () => {
    const { plane, call, planFor, runner } = await start();
    promote(plane.registry, plane.ledger, manifest());
    const plan = await planFor();
    coreDown = true;
    const r = await call(`/v1/plans/${plan}/runs`, { body: {}, as: carol });
    expect(r.status).toBe(503);
    expect(runner.calls).toEqual([]);
    const log = await call('/v1/audit-log?action=run.refused');
    expect(log.body.entries.at(-1)).toMatchObject({ outcome: 'refused', subject: plan, detail: { code: 'IDENTITY_UNAVAILABLE', permission: 'tools.execute' } });
  });

  it('treats an answer about another principal as Core being unavailable', async () => {
    const lying: ToolAccessChecker = async () => ({ allowed: true, principalId: bob.principal.principal_id });
    const { plane, call, planFor } = await start({ toolAccess: lying });
    promote(plane.registry, plane.ledger, manifest());
    const r = await call(`/v1/plans/${await planFor()}/runs`, { body: {}, as: carol });
    expect(r.status).toBe(503);
  });

  it('production refuses to start without the Core tool-permission check', () => {
    expect(() => createToolPlane({ adminToken: ADMIN, production: true, coreIdentity })).toThrow(/tools\/access\/check/);
    // Production also needs durable state (tests/production-fail-closed.test.ts) and the evidence store or its explicit opt-out.
    expect(() => createToolPlane({ adminToken: ADMIN, production: true, coreIdentity, toolAccess, stateDir: mkdtempSync(join(tmpdir(), 'plane-')), evidenceStoreOptOut: true })).not.toThrow();
  });
});

describe('human approvals', () => {
  it('blocks a high-risk tool until a different principal with tools.approve grants it; single use', async () => {
    const { plane, call, planFor, runner } = await start();
    promote(plane.registry, plane.ledger, highRisk());
    const plan = await planFor();

    const blocked = await call(`/v1/plans/${plan}/runs`, { body: {}, as: alice });
    expect(blocked.status).toBe(409);
    expect(blocked.body.run).toMatchObject({ status: 'blocked' });
    expect(blocked.body.run.failure).toMatch(/approval missing/);
    expect(runner.calls).toEqual([]);

    const requested = await call('/v1/approvals', { body: { planId: plan }, as: alice });
    expect(requested.status).toBe(201);
    const approval = requested.body.approval;
    expect(approval).toMatchObject({ status: 'pending', planId: plan, bindings: [{ stepIndex: 0, toolId: 'acme/extractor', risk: 'high' }] });
    expect(approval.inputsDigest).toMatch(/^sha256:[0-9a-f]{64}$/);

    const self = await call(`/v1/approvals/${approval.id}/decision`, { body: { decision: 'grant', reason: 'mine' }, as: alice });
    expect(self.status).toBe(403);
    expect(self.body.error).toBe('SELF_APPROVAL_FORBIDDEN');
    const notApprover = await call(`/v1/approvals/${approval.id}/decision`, { body: { decision: 'grant', reason: 'looks fine' }, as: carol });
    expect(notApprover.status).toBe(403);
    expect(notApprover.body.message).toMatch(/tools\.approve/);
    const adminOnly = await call(`/v1/approvals/${approval.id}/decision`, { body: { decision: 'grant', reason: 'looks fine' }, as: null });
    expect(adminOnly.status).toBe(401);

    const granted = await call(`/v1/approvals/${approval.id}/decision`, { body: { decision: 'grant', reason: 'reviewed the scan' }, as: bob });
    expect(granted.status).toBe(200);
    expect(granted.body.approval).toMatchObject({ status: 'granted', decidedBy: { principalId: bob.principal.principal_id } });

    // Another principal cannot ride on Alice's approval.
    const otherRun = await call(`/v1/plans/${plan}/runs`, { body: {}, as: carol });
    expect(otherRun.body.run.status).toBe('blocked');

    const ran = await call(`/v1/plans/${plan}/runs`, { body: {}, as: alice });
    expect(ran.status).toBe(200);
    expect(ran.body.run).toMatchObject({ status: 'verified', approvals: [approval.id] });
    const execution = plane.ledger.all().find((r) => r.kind === 'execution');
    expect((execution!.payload as Record<string, unknown>).approvals).toEqual([approval.id]);

    const again = await call(`/v1/plans/${plan}/runs`, { body: {}, as: alice });
    expect(again.body.run.status).toBe('blocked');
    expect((await call(`/v1/approvals/${approval.id}`)).body.approval).toMatchObject({ status: 'consumed', consumedByRun: ran.body.run.id });

    const actions = (await call('/v1/audit-log?limit=1000')).body.entries.map((e: { action: string; outcome: string }) => `${e.action}:${e.outcome}`);
    expect(actions).toEqual(expect.arrayContaining(['approval.requested:accepted', 'approval.granted:refused', 'approval.granted:accepted', 'approval.consumed:accepted', 'run.finished:completed']));
  });

  it('does not let a fallback that needs approval run on the primary’s approval', async () => {
    const { plane, call, planFor, runner } = await start();
    promote(plane.registry, plane.ledger, highRisk('acme/primary'));
    promote(plane.registry, plane.ledger, highRisk('acme/fallback'));
    const plan = await planFor();
    const requested = await call('/v1/approvals', { body: { planId: plan }, as: alice });
    const bindings = requested.body.approval.bindings.map((b: { toolId: string }) => b.toolId).sort();
    expect(bindings).toEqual(['acme/fallback', 'acme/primary']);
  });

  it('refuses approval requests for a plan that needs none, and every approval without Core', async () => {
    const { plane, call, planFor } = await start();
    promote(plane.registry, plane.ledger, manifest());
    const r = await call('/v1/approvals', { body: { planId: await planFor() }, as: alice });
    expect(r.status).toBe(409);
    expect(r.body.error).toBe('APPROVAL_NOT_REQUIRED');

    const bare = await start({ coreIdentity: undefined, toolAccess: undefined });
    promote(bare.plane.registry, bare.plane.ledger, highRisk());
    const plan = await bare.planFor();
    expect((await bare.call('/v1/approvals', { body: { planId: plan } })).status).toBe(503);
    expect((await bare.call(`/v1/plans/${plan}/runs`, { body: {} })).body.run.status).toBe('blocked');
  });

  it('lets an approver deny, and a denied approval never covers a run', async () => {
    const { plane, call, planFor } = await start();
    promote(plane.registry, plane.ledger, highRisk());
    const plan = await planFor();
    const { approval } = (await call('/v1/approvals', { body: { planId: plan }, as: alice })).body;
    expect((await call(`/v1/approvals/${approval.id}/decision`, { body: { decision: 'deny', reason: 'unknown vendor' }, as: bob })).body.approval.status).toBe('denied');
    expect((await call(`/v1/plans/${plan}/runs`, { body: {}, as: alice })).body.run.status).toBe('blocked');
    expect((await call('/v1/approvals?status=denied')).body.count).toBe(1);
  });
});

describe('kill switch', () => {
  it('cancels in-flight runs, refuses new runs and approvals, latches the runner, and needs tools.approve to release', async () => {
    const runner = fakeRunner();
    runner.behaviour = 'hang';
    const { plane, call, planFor } = await start({}, runner);
    promote(plane.registry, plane.ledger, manifest());
    const plan = await planFor();
    const started = await call(`/v1/plans/${plan}/runs?wait=false`, { body: {}, as: carol });
    expect(started.status).toBe(202);
    const runId = started.body.run.id as string;
    await waitFor(() => runner.calls.length === 1);

    const engaged = await call('/v1/kill-switch', { body: { engaged: true, reason: 'suspicious egress' } });
    expect(engaged.status).toBe(200);
    expect(engaged.body).toMatchObject({ killSwitch: { engaged: true, reason: 'suspicious egress' }, cancelledRuns: [runId], runner: { ok: true } });
    expect(runner.kills).toEqual([{ engaged: true, reason: 'suspicious egress' }]);
    await waitFor(async () => (await call(`/v1/runs/${runId}`)).body.run.status === 'cancelled');
    const cancelled = (await call(`/v1/runs/${runId}`)).body.run;
    expect(cancelled.cancellation).toMatchObject({ killSwitch: true });
    expect(cancelled.steps[0].attempts.at(-1).outcome).toBe('cancelled');
    expect(runner.cancels).toContain(runId);

    const refused = await call(`/v1/plans/${plan}/runs`, { body: {}, as: carol });
    expect(refused.status).toBe(423);
    expect(refused.body.error).toBe('KILL_SWITCH_ENGAGED');
    expect((await call('/v1/approvals', { body: { planId: plan }, as: alice })).status).toBe(423);

    expect((await call('/v1/kill-switch', { body: { engaged: false, reason: 'all clear' } })).status).toBe(401);
    expect((await call('/v1/kill-switch', { body: { engaged: false, reason: 'all clear' }, as: carol })).status).toBe(403);
    const released = await call('/v1/kill-switch', { body: { engaged: false, reason: 'all clear' }, as: bob });
    expect(released.body.killSwitch).toMatchObject({ engaged: false, generation: 2, by: { principalId: bob.principal.principal_id } });
    expect(runner.kills.at(-1)).toEqual({ engaged: false, reason: 'all clear' });

    runner.behaviour = 'ok';
    expect((await call(`/v1/plans/${plan}/runs`, { body: {}, as: carol })).status).toBe(200);
  });

  it('engages without Core, and reports (and audits) a runner it could not latch', async () => {
    const runner = fakeRunner();
    runner.killFails = true;
    const { call } = await start({}, runner);
    coreDown = true;
    const r = await call('/v1/kill-switch', { body: { engaged: true, reason: 'core is down too' }, as: alice });
    expect(r.status).toBe(200);
    expect(r.body.killSwitch.engaged).toBe(true);
    expect(r.body.killSwitch.by).toEqual({ kind: 'admin-token' });
    expect(r.body.runner).toMatchObject({ ok: false, error: 'runner unreachable' });
    expect((await call('/v1/audit-log?action=runner.signal-failed')).body.entries).toHaveLength(1);
    // Release still needs Core: with Core down it is refused.
    expect((await call('/v1/kill-switch', { body: { engaged: false, reason: 'resume' }, as: bob })).status).toBe(503);
  });

  it('survives a restart and re-latches the runner on start', async () => {
    const stateDir = mkdtempSync(join(tmpdir(), 'plane-'));
    const first = await start({ stateDir });
    await first.call('/v1/kill-switch', { body: { engaged: true, reason: 'hold everything' } });
    await servers.pop()!();
    const runner = fakeRunner();
    const second = await start({ stateDir }, runner);
    await second.plane.initialRunnerSignal;
    expect(runner.kills).toEqual([{ engaged: true, reason: 'hold everything' }]);
    expect((await second.call('/v1/kill-switch')).body.killSwitch).toMatchObject({ engaged: true, reason: 'hold everything' });
    promote(second.plane.registry, second.plane.ledger, manifest());
    expect((await second.call(`/v1/plans/${await second.planFor()}/runs`, { body: {}, as: carol })).status).toBe(423);
  });
});

describe('run cancellation', () => {
  it('cancels a running run even when the executor ignores its signal', async () => {
    const runner = fakeRunner();
    runner.behaviour = 'hang';
    const { plane, call, planFor } = await start({}, runner);
    promote(plane.registry, plane.ledger, manifest());
    const runId = (await call(`/v1/plans/${await planFor()}/runs?wait=false`, { body: {}, as: carol })).body.run.id as string;
    await waitFor(() => runner.calls.length === 1);

    expect((await call(`/v1/runs/${runId}/cancel`, { body: { reason: 'x' }, as: carol })).body.error).toBe('INVALID_REASON');
    // Dave holds no tool permission; he is neither the initiator nor an approver.
    expect((await call(`/v1/runs/${runId}/cancel`, { body: { reason: 'not mine' }, as: dave })).status).toBe(403);
    const r = await call(`/v1/runs/${runId}/cancel`, { body: { reason: 'wrong input' }, as: carol });
    expect(r.status).toBe(202);
    await waitFor(async () => (await call(`/v1/runs/${runId}`)).body.run.status === 'cancelled');
    const run = (await call(`/v1/runs/${runId}`)).body.run;
    expect(run).toMatchObject({ status: 'cancelled', cancellation: { by: carol.principal.principal_id, reason: 'wrong input', killSwitch: false } });
    expect(run.steps[0].verified).toBe(false);
    expect(plane.ledger.all().some((e) => e.kind === 'execution')).toBe(false);
    expect(runner.cancels).toEqual([runId]);

    const late = await call(`/v1/runs/${runId}/cancel`, { body: { reason: 'again please' }, as: carol });
    expect(late.status).toBe(409);
    expect(late.body.error).toBe('RUN_NOT_RUNNING');
  });

  it("lets an approver cancel someone else's run, but not a plain executor", async () => {
    const runner = fakeRunner();
    runner.behaviour = 'slow';
    const { plane, call, planFor } = await start({}, runner);
    promote(plane.registry, plane.ledger, manifest());
    const plan = await planFor();
    const runId = (await call(`/v1/plans/${plan}/runs?wait=false`, { body: {}, as: alice })).body.run.id as string;
    await waitFor(() => runner.calls.length === 1);
    expect((await call(`/v1/runs/${runId}/cancel`, { body: { reason: 'stop that' }, as: carol })).status).toBe(403);
    expect((await call(`/v1/runs/${runId}/cancel`, { body: { reason: 'stop that' }, as: bob })).status).toBe(202);
    await waitFor(async () => (await call(`/v1/runs/${runId}`)).body.run.status === 'cancelled');
  });
});

describe('capabilities', () => {
  it('reports per-tier executability from the runner, approvals and the kill switch', async () => {
    const { call } = await start();
    const caps = (await call('/v1/capabilities')).body;
    expect(caps).toMatchObject({
      identity: { coreSession: true, coreToolPermissions: true },
      approvals: { enabled: true, selfApproval: false, singleUse: true },
      killSwitch: { engaged: false },
      runner: { configured: true, reachable: true },
      tiers: {
        low: { executable: true, approval: 'when-unscanned-or-patched' },
        high: { executable: true, approval: 'always' },
        critical: { executable: false, approval: 'always' },
      },
    });
    expect(caps.tiers.critical.reasons.join(' ')).toMatch(/VM runner/);
    await call('/v1/kill-switch', { body: { engaged: true, reason: 'drill' } });
    const held = (await call('/v1/capabilities')).body;
    for (const risk of ['low', 'medium', 'high', 'critical']) expect(held.tiers[risk].executable).toBe(false);
  });

  it('says high/critical are not executable without approvals, and nothing is without a runner', async () => {
    const bare = await start({ coreIdentity: undefined, toolAccess: undefined });
    const caps = (await bare.call('/v1/capabilities')).body;
    expect(caps.approvals.enabled).toBe(false);
    expect(caps.tiers.high.executable).toBe(false);
    expect(caps.tiers.low.executable).toBe(true);
    const plane = createToolPlane({ adminToken: ADMIN });
    await new Promise<void>((resolve) => plane.server.listen(0, '127.0.0.1', resolve));
    servers.push(() => new Promise((resolve) => plane.server.close(() => resolve())));
    const res = await fetch(`http://127.0.0.1:${(plane.server.address() as AddressInfo).port}/v1/capabilities`, { headers: { authorization: `Bearer ${ADMIN}` } });
    const none = (await res.json()) as Record<string, any>;
    expect(none.runner).toMatchObject({ configured: false, reachable: false });
    expect(Object.values(none.tiers).every((t: any) => t.executable === false)).toBe(true);
  });

  it('in production requires the boundary each tier needs', async () => {
    const runner = fakeRunner();
    runner.caps.production = true; // a production runner; a non-production one makes every tier non-executable
    runner.caps.tiers.medium = { runs: true, boundary: 'none' };
    const { call } = await start({ production: true, stateDir: mkdtempSync(join(tmpdir(), 'plane-')), evidenceStoreOptOut: true }, runner);
    const caps = (await call('/v1/capabilities')).body;
    expect(caps.tiers.medium.executable).toBe(false);
    expect(caps.tiers.medium.reasons.join(' ')).toMatch(/namespace-sandbox/);
    expect(caps.tiers.low.executable).toBe(true);
  });
});

describe('central audit log', () => {
  it('records registry writes and control decisions and exposes a verified chain head', async () => {
    const { call } = await start();
    await call('/v1/tools', { body: manifest() });
    await call('/v1/kill-switch', { body: { engaged: true, reason: 'drill' } });
    const log = (await call('/v1/audit-log')).body;
    expect(log.chain).toEqual({ ok: true, problem: null });
    expect(log.entries.map((e: { action: string }) => e.action)).toEqual(['tool.registered', 'kill-switch.engaged']);
    expect(log.head).toBe(log.entries.at(-1).hash);
    // No credential ever reaches the log.
    expect(JSON.stringify(log)).not.toContain(ADMIN);
    expect((await call('/v1/audit-log?limit=0')).status).toBe(400);
  });

  it('refuses to start on top of a tampered audit log', async () => {
    const stateDir = mkdtempSync(join(tmpdir(), 'plane-'));
    const first = await start({ stateDir });
    await first.call('/v1/kill-switch', { body: { engaged: true, reason: 'drill one' } });
    await first.call('/v1/kill-switch', { body: { engaged: true, reason: 'drill two' } });
    await servers.pop()!();
    const file = join(stateDir, 'audit.log');
    const lines = readFileSync(file, 'utf8').trim().split('\n');
    writeFileSync(file, `${lines[1]}\n`); // drop the first entry
    expect(() => createToolPlane({ adminToken: ADMIN, stateDir })).toThrow(/tampered|out of order/);
  });
});
