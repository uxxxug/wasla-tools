/**
 * F-8: the orchestrator's in-memory plans and runs are bounded. Before, every
 * POST /v1/plans and every run stayed in a Map for the life of the process,
 * so memory grew without limit (only the per-client rate limit slowed it).
 */
import { describe, expect, it } from 'vitest';
import { EvidenceLedger } from '../src/evidence.js';
import { ToolRegistry } from '../src/registry.js';
import { DEFAULT_LIMITS, Orchestrator, type Executor } from '../src/orchestrator.js';
import type { TaskSpec, ToolManifest } from '../src/contracts.js';
import { manifest, passingScan } from './fixtures.js';

function promote(registry: ToolRegistry, ledger: EvidenceLedger, item: ToolManifest): void {
  registry.register(item);
  const ev = (kind: 'source-identified' | 'scan' | 'install' | 'healthcheck') =>
    ledger.append({ kind, phase: 'verified', subject: item.id, artifactDigest: item.source.digest, issuer: 'test' }).id;
  registry.transition({ id: item.id, to: 'scanning', evidenceId: ev('source-identified'), actor: 'test' });
  registry.transition({ id: item.id, to: 'accepted', evidenceId: ev('scan'), actor: 'test', scan: passingScan });
  registry.transition({ id: item.id, to: 'installed', evidenceId: ev('install'), actor: 'test' });
  registry.transition({ id: item.id, to: 'available', evidenceId: ev('healthcheck'), actor: 'test' });
}

const task: TaskSpec = { id: 't', goal: 'extract', steps: [{ capability: 'text.extract', input: { text: 'hello' } }] };

function setup(limits: { plans?: number; runs?: number }) {
  const gates: Array<() => void> = [];
  const executor: Executor = {
    execute: ({ tool }) =>
      new Promise((resolve) => {
        gates.push(() => resolve({ ok: true, output: { text: 'hello' }, detail: '', measuredDigest: tool.manifest.source.digest, durationMs: 1 }));
      }),
  };
  const ledger = new EvidenceLedger();
  const registry = new ToolRegistry(ledger);
  promote(registry, ledger, manifest());
  const orchestrator = new Orchestrator({ registry, ledger, executor, limits });
  const release = async () => {
    while (orchestrator.activeRunIds().length > 0) {
      while (gates.length) gates.shift()!();
      await new Promise((resolve) => setTimeout(resolve, 1));
    }
  };
  return { orchestrator, release, gates };
}

describe('orchestrator memory bounds', () => {
  it('has finite defaults and refuses a non-positive limit', () => {
    expect(DEFAULT_LIMITS.plans).toBeGreaterThan(0);
    expect(DEFAULT_LIMITS.runs).toBeGreaterThan(0);
    for (const bad of [0, -1, 1.5, Number.NaN]) {
      expect(() => setup({ plans: bad }), String(bad)).toThrow(/limits.plans/);
      expect(() => setup({ runs: bad }), String(bad)).toThrow(/limits.runs/);
    }
  });

  it('keeps at most `plans` plans, forgetting the oldest first', () => {
    const { orchestrator } = setup({ plans: 3 });
    const ids = Array.from({ length: 5 }, () => orchestrator.plan(task).id);
    expect(() => orchestrator.getPlan(ids[0]!)).toThrow(/unknown plan/);
    expect(() => orchestrator.getPlan(ids[1]!)).toThrow(/unknown plan/);
    for (const id of ids.slice(2)) expect(orchestrator.getPlan(id).id).toBe(id);
    // The bound inputs go with the plan.
    expect(() => orchestrator.planInputsDigest(ids[0]!)).toThrow(/unknown plan/);
    expect(orchestrator.planInputsDigest(ids[4]!)).toMatch(/^[0-9a-f]{64}$|^sha256:/);
  });

  it('never forgets a plan that has a running run; refuses when all are in use', async () => {
    const { orchestrator, release } = setup({ plans: 2, runs: 10 });
    const a = orchestrator.plan(task);
    const b = orchestrator.plan(task);
    const runA = orchestrator.start(a);
    orchestrator.start(b);
    expect(() => orchestrator.plan(task)).toThrow(expect.objectContaining({ code: 'PLAN_LIMIT' }));
    expect(orchestrator.getPlan(a.id)).toBe(a);
    await release();
    expect((await runA.done).status).not.toBe('running');
    const c = orchestrator.plan(task); // a and b have ended: the oldest goes
    expect(() => orchestrator.getPlan(a.id)).toThrow(/unknown plan/);
    expect(orchestrator.getPlan(b.id)).toBe(b);
    expect(orchestrator.getPlan(c.id)).toBe(c);
  });

  it('keeps at most `runs` runs, forgetting only ended ones; refuses when all are running', async () => {
    const { orchestrator, release } = setup({ plans: 10, runs: 2 });
    const plan = orchestrator.plan(task);
    const first = orchestrator.start(plan);
    await release();
    await first.done;
    const second = orchestrator.start(plan);
    const third = orchestrator.start(plan); // evicts the ended first run
    expect(() => orchestrator.getRun(first.record.id)).toThrow(/unknown run/);
    expect(orchestrator.activeRunIds().sort()).toEqual([second.record.id, third.record.id].sort());
    expect(() => orchestrator.assertRunCapacity()).toThrow(expect.objectContaining({ code: 'RUN_LIMIT' }));
    expect(() => orchestrator.start(plan)).toThrow(expect.objectContaining({ code: 'RUN_LIMIT' }));
    expect(orchestrator.getRun(second.record.id).status).toBe('running');
    await release();
    expect(() => orchestrator.assertRunCapacity()).not.toThrow();
    const fourth = orchestrator.start(plan);
    expect(orchestrator.getRun(fourth.record.id).status).toBe('running');
    await release();
  });

  it('skips a running oldest run and forgets a newer ended one instead', async () => {
    const { orchestrator, release, gates } = setup({ plans: 10, runs: 2 });
    const plan = orchestrator.plan(task);
    const oldest = orchestrator.start(plan);
    const newer = orchestrator.start(plan);
    while (gates.length < 2) await new Promise((resolve) => setTimeout(resolve, 1));
    gates.splice(1, 1)[0]!(); // only the newer run ends
    await newer.done;
    const third = orchestrator.start(plan);
    expect(orchestrator.getRun(oldest.record.id).status).toBe('running');
    expect(() => orchestrator.getRun(newer.record.id)).toThrow(/unknown run/);
    expect(orchestrator.getRun(third.record.id).status).toBe('running');
    await release();
  });
});
