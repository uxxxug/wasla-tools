/**
 * Approval ⇄ inputs binding (DIRECTIVE §10.1).
 *
 * What a human approved is a digest of the plan's bound inputs. These tests
 * prove that the digest is the inputs that execute: the orchestrator keeps a
 * frozen deep copy taken at plan time, recomputes the digest right before
 * every approval-gated attempt, and the approval store refuses any mismatch;
 * an approval is consumed once, by one run, of one plan; and a run that
 * started before the decision cannot pick the approval up mid-flight.
 */
import { describe, expect, it } from 'vitest';
import { createHash } from 'node:crypto';
import { canonical } from '../src/audit.js';
import { ApprovalStore, inputsDigestOf, type ApprovalBinding } from '../src/control.js';
import { EvidenceLedger } from '../src/evidence.js';
import { ToolRegistry } from '../src/registry.js';
import { Orchestrator, type Executor, type ApprovalContext } from '../src/orchestrator.js';
import type { RunInitiator } from '../src/identity.js';
import { manifest, translateContract } from './fixtures.js';
import { alice, bob, carol, fakeRunner, highRisk, promote, start, waitFor } from './control-harness.js';

const D = (c: string) => `sha256:${c.repeat(64)}`;

function who(n: number): RunInitiator {
  const id = `${String(n).padStart(8, '0')}-0000-4000-8000-000000000000`;
  return { source: 'core-session', principalId: id, identityId: id.replace('4000', '4111'), sessionId: id.replace('8000', '8222'), serviceName: null, roles: ['platform_admin'], organizationIds: [], verifiedAt: '2026-12-13T00:00:00.000Z' };
}

describe('approval store: inputs digest and timing', () => {
  const binding: ApprovalBinding = { stepIndex: 0, toolId: 'acme/x', artifactDigest: D('a'), risk: 'high' };
  const granted = () => {
    const store = new ApprovalStore([], () => {}, () => new Date('2026-12-13T00:00:00Z'));
    const a = store.request({ planId: 'plan-1', inputsDigest: D('1'), bindings: [binding], requester: who(1) });
    store.decide(a.id, { approver: who(2), decision: 'grant', reason: 'reviewed' });
    return { store, a };
  };
  const base = { planId: 'plan-1', runId: 'run-1', stepIndex: 0, toolId: 'acme/x', artifactDigest: D('a'), risk: 'high' as const, initiator: who(1), runStartedAt: '2026-12-13T00:00:01.000Z' };

  it('refuses a run whose inputs hash to anything but the approved digest, and does not consume', () => {
    const { store, a } = granted();
    const wrong = store.check({ ...base, inputsDigest: D('2') });
    expect(wrong.granted).toBe(false);
    expect(wrong.detail).toMatch(/granted for inputs sha256:1{64}, the run would execute sha256:2{64}/);
    expect(store.get(a.id).status).toBe('granted');
    expect(store.check({ ...base, inputsDigest: D('1') })).toMatchObject({ granted: true, consumed: true });
  });

  it('refuses a missing or malformed digest instead of skipping the comparison', () => {
    const { store, a } = granted();
    expect(store.check({ ...base, inputsDigest: '' }).granted).toBe(false);
    expect(store.check({ ...base, inputsDigest: undefined as unknown as string }).detail).toMatch(/did not present a digest/);
    expect(store.get(a.id).status).toBe('granted');
    expect(() => store.request({ planId: 'p', inputsDigest: 'not-a-digest', bindings: [binding], requester: who(1) })).toThrow(/inputsDigest/);
  });

  it('does not cover a run that started before the approval was decided', () => {
    const { store, a } = granted();
    const early = store.check({ ...base, inputsDigest: D('1'), runStartedAt: '2026-12-12T23:59:59.000Z' });
    expect(early.granted).toBe(false);
    expect(early.detail).toMatch(/decided after run run-1 started/);
    expect(store.get(a.id).status).toBe('granted');
  });

  it('evaluate() never changes state; consume() refuses a second consumption', () => {
    const { store, a } = granted();
    const verdict = store.evaluate({ ...base, inputsDigest: D('1') });
    expect(verdict.pendingConsumption).toEqual({ approvalId: a.id, runId: 'run-1' });
    expect(store.get(a.id).status).toBe('granted');
    store.consume(a.id, 'run-1');
    expect(() => store.consume(a.id, 'run-2')).toThrow(/consumed; it cannot be consumed/);
    expect(store.check({ ...base, runId: 'run-2', inputsDigest: D('1') }).detail).toMatch(/consumed by run-1/);
  });

  it('digests the canonical encoding: key order does not matter, content does', () => {
    expect(inputsDigestOf([{ a: 1, b: { c: 2, d: 3 } }])).toBe(inputsDigestOf([{ b: { d: 3, c: 2 }, a: 1 }]));
    expect(inputsDigestOf([{ a: 1 }])).not.toBe(inputsDigestOf([{ a: 2 }]));
    expect(inputsDigestOf([{ a: 1 }])).toBe(`sha256:${createHash('sha256').update(canonical([{ a: 1 }])).digest('hex')}`);
  });
});

describe('orchestrator: frozen deep copy of plan inputs', () => {
  function rig(answer?: (ctx: ApprovalContext) => { granted: boolean; detail: string; approvalId?: string }) {
    const ledger = new EvidenceLedger();
    const registry = new ToolRegistry(ledger);
    promote(registry, ledger, highRisk());
    const seen: unknown[] = [];
    const executor: Executor = {
      async execute({ tool, input }) {
        seen.push(JSON.parse(JSON.stringify(input)));
        // A hostile or buggy executor mutating what it was handed.
        (input as { text: string }).text = 'MUTATED BY EXECUTOR';
        return { ok: true, output: { text: 'x', length: 1 }, detail: '', measuredDigest: tool.manifest.source.digest, durationMs: 1 };
      },
    };
    const contexts: ApprovalContext[] = [];
    const orchestrator = new Orchestrator({
      registry,
      ledger,
      executor,
      approvals: (ctx) => {
        contexts.push(ctx);
        return answer ? answer(ctx) : { granted: true, detail: 'ok', approvalId: 'approval-x' };
      },
    });
    return { orchestrator, seen, contexts };
  }

  it('mutating the TaskSpec after planning changes neither the digest nor what runs', async () => {
    const { orchestrator, seen, contexts } = rig();
    const input = { text: 'approved bytes' };
    const plan = orchestrator.plan({ id: 't', goal: 'g', steps: [{ capability: 'text.extract', input }] });
    const digest = orchestrator.planInputsDigest(plan.id);
    input.text = 'swapped after approval';
    expect(orchestrator.planInputsDigest(plan.id)).toBe(digest);
    const run = await orchestrator.run(plan, { initiator: who(1) });
    expect(run.status).toBe('verified');
    expect(seen).toEqual([{ text: 'approved bytes' }]);
    expect(contexts[0]!.inputsDigest).toBe(digest);
  });

  it('an executor that mutates its input cannot reach the plan inputs or a later run', async () => {
    const { orchestrator, seen } = rig();
    const plan = orchestrator.plan({ id: 't', goal: 'g', steps: [{ capability: 'text.extract', input: { text: 'approved bytes' } }] });
    await orchestrator.run(plan, { initiator: who(1) });
    await orchestrator.run(plan, { initiator: who(1) });
    expect(seen).toEqual([{ text: 'approved bytes' }, { text: 'approved bytes' }]);
    expect(orchestrator.planInputs(plan.id)).toEqual([{ text: 'approved bytes' }]);
  });

  it('returns a deeply frozen plan and inputs: in-process mutation throws', () => {
    const { orchestrator } = rig();
    const plan = orchestrator.plan({ id: 't', goal: 'g', steps: [{ capability: 'text.extract', input: { text: 'a' } }] });
    expect(Object.isFrozen(plan)).toBe(true);
    expect(Object.isFrozen(plan.steps[0])).toBe(true);
    expect(() => {
      (plan.steps[0] as { fallbackToolIds: string[] }).fallbackToolIds.push('acme/evil');
    }).toThrow(TypeError);
    const internal = (orchestrator as unknown as { inputs: Map<string, unknown[]> }).inputs.get(plan.id)!;
    expect(() => {
      (internal[0] as { text: string }).text = 'b';
    }).toThrow(TypeError);
  });

  it('refuses to run when the stored inputs no longer hash to the plan-time digest (blocked, tool not executed)', async () => {
    const { orchestrator, seen, contexts } = rig();
    const plan = orchestrator.plan({ id: 't', goal: 'g', steps: [{ capability: 'text.extract', input: { text: 'approved bytes' } }] });
    // Simulates an in-process bug replacing the bound inputs after approval.
    (orchestrator as unknown as { inputs: Map<string, unknown[]> }).inputs.set(plan.id, [{ text: 'other bytes' }]);
    const run = await orchestrator.run(plan, { initiator: who(1) });
    expect(run.status).toBe('blocked');
    expect(run.failure).toBe('plan inputs changed after planning');
    expect(run.steps[0]!.attempts[0]!.detail).toMatch(/inputs hash to .* not the .* recorded when it was made/);
    expect(seen).toEqual([]);
    expect(contexts).toEqual([]);
  });

  it('refuses a look-alike plan object (same id, other steps)', () => {
    const { orchestrator } = rig();
    const plan = orchestrator.plan({ id: 't', goal: 'g', steps: [{ capability: 'text.extract', input: { text: 'a' } }] });
    const forged = JSON.parse(JSON.stringify(plan));
    forged.steps[0].timeoutMs = 999_999;
    expect(() => orchestrator.start(forged)).toThrow(/differs from the plan that was made/);
    expect(() => orchestrator.start(JSON.parse(JSON.stringify(plan)))).not.toThrow();
  });

  it('refuses inputs JSON cannot carry faithfully (they could not be digested as they execute)', () => {
    const { orchestrator } = rig();
    expect(() => orchestrator.plan({ id: 't', goal: 'g', steps: [{ capability: 'text.extract', input: { text: 'a', when: new Date() } as never }] })).toThrow(/JSON round trip/);
    const cyclic: Record<string, unknown> = { text: 'a' };
    cyclic.self = cyclic;
    expect(() => orchestrator.plan({ id: 't', goal: 'g', steps: [{ capability: 'text.extract', input: cyclic as never }] })).toThrow(/not JSON-serializable/);
  });
});

describe('approval binding end to end over HTTP', () => {
  it('shows the approver the exact inputs; the stored digest matches them', async () => {
    const { plane, call, planFor } = await start();
    promote(plane.registry, plane.ledger, highRisk());
    const plan = await planFor();
    const r = await call('/v1/approvals', { body: { planId: plan }, as: alice });
    expect(r.status).toBe(201);
    expect(r.body.inputs).toEqual([{ text: 'hello' }]);
    expect(r.body.approval.inputsDigest).toBe(inputsDigestOf([{ text: 'hello' }]));
    const requested = (await call('/v1/audit-log?action=approval.requested')).body.entries.at(-1);
    expect(requested.detail.inputsDigest).toBe(r.body.approval.inputsDigest);
  });

  it('an approval for one plan never covers another plan with identical inputs', async () => {
    const { plane, call, planFor, runner } = await start();
    promote(plane.registry, plane.ledger, highRisk());
    const planA = await planFor();
    const planB = await planFor();
    const { approval } = (await call('/v1/approvals', { body: { planId: planA }, as: alice })).body;
    await call(`/v1/approvals/${approval.id}/decision`, { body: { decision: 'grant', reason: 'reviewed plan A' }, as: bob });
    const onB = await call(`/v1/plans/${planB}/runs`, { body: {}, as: alice });
    expect(onB.body.run.status).toBe('blocked');
    expect(runner.calls).toEqual([]);
    expect((await call(`/v1/approvals/${approval.id}`)).body.approval.status).toBe('granted');
    expect((await call(`/v1/plans/${planA}/runs`, { body: {}, as: alice })).body.run.status).toBe('verified');
  });

  it('race: concurrent runs after one grant — exactly one consumes it, one consumption entry', async () => {
    const { plane, call, planFor, runner } = await start();
    promote(plane.registry, plane.ledger, highRisk());
    const plan = await planFor();
    const { approval } = (await call('/v1/approvals', { body: { planId: plan }, as: alice })).body;
    await call(`/v1/approvals/${approval.id}/decision`, { body: { decision: 'grant', reason: 'reviewed' }, as: bob });
    const results = await Promise.all(Array.from({ length: 5 }, () => call(`/v1/plans/${plan}/runs`, { body: {}, as: alice })));
    const statuses = results.map((r) => r.body.run.status).sort();
    expect(statuses).toEqual(['blocked', 'blocked', 'blocked', 'blocked', 'verified']);
    expect(runner.calls).toHaveLength(1);
    expect((await call('/v1/audit-log?action=approval.consumed')).body.entries).toHaveLength(1);
  });

  it('race: a run started before the grant cannot pick the approval up for a later step', async () => {
    const runner = fakeRunner();
    const { plane, call } = await start({}, runner);
    // step 0: low-risk translate (no approval); step 1: high-risk extract (approval).
    promote(plane.registry, plane.ledger, manifest({ id: 'acme/translator', capabilities: [translateContract] }));
    promote(plane.registry, plane.ledger, highRisk());
    let release!: () => void;
    const gate = new Promise<void>((resolve) => (release = resolve));
    runner.onExecute = async (toolId) => {
      if (toolId === 'acme/translator') await gate;
    };
    runner.executor.execute = ((original) =>
      async (request: Parameters<Executor['execute']>[0]) => {
        const result = await original(request);
        return request.tool.manifest.id === 'acme/translator' ? { ...result, output: { text: 'hola' } } : result;
      })(runner.executor.execute.bind(runner.executor));
    const task = { id: 't', goal: 'g', steps: [{ capability: 'text.translate', input: { text: 'hi', to: 'es' } }, { capability: 'text.extract', input: { text: 'approved bytes' } }] };
    const plan = (await call('/v1/plans', { body: task })).body.plan.id as string;
    const { approval } = (await call('/v1/approvals', { body: { planId: plan }, as: alice })).body;

    const early = await call(`/v1/plans/${plan}/runs?wait=false`, { body: {}, as: alice });
    await waitFor(() => runner.calls.includes('acme/translator'));
    await new Promise((r) => setTimeout(r, 5)); // decision strictly after the run started
    expect((await call(`/v1/approvals/${approval.id}/decision`, { body: { decision: 'grant', reason: 'reviewed' }, as: bob })).status).toBe(200);
    release();
    await waitFor(async () => (await call(`/v1/runs/${early.body.run.id}`)).body.run.status !== 'running');
    const earlyRun = (await call(`/v1/runs/${early.body.run.id}`)).body.run;
    expect(earlyRun.status).toBe('blocked');
    expect(JSON.stringify(earlyRun.steps[1].attempts)).toMatch(/decided after run/);
    expect(runner.calls).toEqual(['acme/translator']);
    expect((await call(`/v1/approvals/${approval.id}`)).body.approval.status).toBe('granted');

    const later = await call(`/v1/plans/${plan}/runs`, { body: {}, as: alice });
    expect(later.body.run.status).toBe('verified');
    expect(runner.inputs.at(-1)).toEqual({ text: 'approved bytes' });
    expect((await call(`/v1/approvals/${approval.id}`)).body.approval).toMatchObject({ status: 'consumed', consumedByRun: later.body.run.id });
  });

  it('another principal (carol) cannot use alice’s approval even concurrently with alice', async () => {
    const { plane, call, planFor } = await start();
    promote(plane.registry, plane.ledger, highRisk());
    const plan = await planFor();
    const { approval } = (await call('/v1/approvals', { body: { planId: plan }, as: alice })).body;
    await call(`/v1/approvals/${approval.id}/decision`, { body: { decision: 'grant', reason: 'reviewed' }, as: bob });
    const [c, a] = await Promise.all([call(`/v1/plans/${plan}/runs`, { body: {}, as: carol }), call(`/v1/plans/${plan}/runs`, { body: {}, as: alice })]);
    expect(c.body.run.status).toBe('blocked');
    expect(a.body.run.status).toBe('verified');
  });
});
