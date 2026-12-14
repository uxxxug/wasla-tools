import { describe, expect, it } from 'vitest';
import { EvidenceLedger } from '../src/evidence.js';
import { ToolRegistry } from '../src/registry.js';
import { ContractError, Orchestrator, validateContract, type Executor } from '../src/orchestrator.js';
import type { TaskSpec, ToolManifest } from '../src/contracts.js';
import { DIGEST, extractContract, manifest, passingScan } from './fixtures.js';

function promote(registry: ToolRegistry, ledger: EvidenceLedger, item: ToolManifest, scan = passingScan): void {
  registry.register(item);
  const subject = item.id;
  const source = ledger.append({ kind: 'source-identified', phase: 'verified', subject, artifactDigest: item.source.digest, issuer: 'adapter' });
  const scanEvidence = ledger.append({ kind: 'scan', phase: 'verified', subject, artifactDigest: item.source.digest, issuer: 'scanner' });
  const install = ledger.append({ kind: 'install', phase: 'verified', subject, artifactDigest: item.source.digest, issuer: 'runner' });
  const health = ledger.append({ kind: 'healthcheck', phase: 'verified', subject, artifactDigest: item.source.digest, issuer: 'runner' });
  registry.transition({ id: subject, to: 'scanning', evidenceId: source.id, actor: 'test' });
  registry.transition({ id: subject, to: 'accepted', evidenceId: scanEvidence.id, actor: 'test', scan });
  registry.transition({ id: subject, to: 'installed', evidenceId: install.id, actor: 'test' });
  registry.transition({ id: subject, to: 'available', evidenceId: health.id, actor: 'test' });
}

function task(overrides: Partial<TaskSpec> = {}): TaskSpec {
  return {
    id: 'task-1',
    goal: 'extract text from the document',
    steps: [{ capability: 'text.extract', input: { text: 'hello' } }],
    ...overrides,
  };
}

function executor(toolBehaviour: Record<string, { ok: boolean; output?: unknown; detail?: string; digest?: string }>): Executor {
  return {
    async execute({ tool }) {
      const behaviour = toolBehaviour[tool.manifest.id] ?? { ok: false, detail: 'not stubbed' };
      return {
        ok: behaviour.ok,
        output: behaviour.output,
        detail: behaviour.detail ?? '',
        measuredDigest: behaviour.digest ?? tool.manifest.source.digest,
        durationMs: 1,
      };
    },
  };
}

function setup(behaviour = {}) {
  const ledger = new EvidenceLedger();
  const registry = new ToolRegistry(ledger);
  return { ledger, registry, orchestrator: new Orchestrator({ registry, ledger, executor: executor(behaviour) }) };
}

describe('orchestrator', () => {
  it('selects a tool by capability contract, not by name', () => {
    const { ledger, registry, orchestrator } = setup({});
    promote(registry, ledger, manifest({ id: 'zzz/last-alphabetically', name: 'unrelated-name' }));
    const plan = orchestrator.plan(task());
    expect(plan.steps[0]!.toolId).toBe('zzz/last-alphabetically');
    expect(plan.refusals).toEqual([]);
  });

  it('records a refusal when no available tool declares the capability', () => {
    const { ledger, registry, orchestrator } = setup({});
    registry.register(manifest()); // discovered only
    const plan = orchestrator.plan(task());
    expect(plan.steps[0]!.toolId).toBeNull();
    expect(plan.refusals[0]!.reason).toMatch(/declared by acme\/extractor:discovered/);
  });

  it('blocks a run whose plan has no tool, and says why', async () => {
    const { orchestrator } = setup({});
    const plan = orchestrator.plan(task());
    const run = await orchestrator.run(plan);
    expect(run.status).toBe('blocked');
    expect(run.failure).toMatch(/no tool could serve/);
  });

  it('verifies a successful run and records execution evidence', async () => {
    const { ledger, registry, orchestrator } = setup({
      'acme/extractor': { ok: true, output: { text: 'hello', length: 5 } },
    });
    promote(registry, ledger, manifest());
    const run = await orchestrator.run(orchestrator.plan(task()));
    expect(run.status).toBe('verified');
    expect(run.result).toEqual({ text: 'hello', length: 5 });
    const execution = ledger.all().filter((record) => record.kind === 'execution');
    expect(execution).toHaveLength(1);
    expect(execution[0]!.phase).toBe('verified');
  });

  it('fails the run when the tool output does not satisfy the contract', async () => {
    const { ledger, registry, orchestrator } = setup({
      'acme/extractor': { ok: true, output: { text: 'hello' } }, // length missing
    });
    promote(registry, ledger, manifest());
    const run = await orchestrator.run(orchestrator.plan(task()));
    expect(run.status).toBe('failed');
    expect(run.steps[0]!.attempts[0]!.outcome).toBe('invalid-output');
    expect(ledger.all().some((record) => record.kind === 'execution')).toBe(false);
  });

  it('falls back to the next candidate when the first fails', async () => {
    const { ledger, registry, orchestrator } = setup({
      'acme/first': { ok: false, detail: 'crashed' },
      'acme/second': { ok: true, output: { text: 'hello', length: 5 } },
    });
    promote(registry, ledger, manifest({ id: 'acme/first' }));
    promote(registry, ledger, manifest({ id: 'acme/second' }));
    const plan = orchestrator.plan(task());
    expect(plan.steps[0]!.fallbackToolIds).toEqual(['acme/second']);
    const run = await orchestrator.run(plan);
    expect(run.status).toBe('verified');
    expect(run.steps[0]!.attempts.map((attempt) => attempt.toolId)).toEqual(['acme/first', 'acme/second']);
  });

  it('refuses a run whose measured digest is not the evidenced artifact', async () => {
    const { ledger, registry, orchestrator } = setup({
      'acme/extractor': { ok: true, output: { text: 'hello', length: 5 }, digest: `sha256:${'f'.repeat(64)}` },
    });
    promote(registry, ledger, manifest());
    const run = await orchestrator.run(orchestrator.plan(task()));
    expect(run.status).toBe('failed');
    expect(run.steps[0]!.attempts[0]!.detail).toMatch(/measured digest/);
    expect(ledger.all().some((record) => record.kind === 'execution')).toBe(false);
  });

  it('blocks a high-risk tool without human approval', async () => {
    const { ledger, registry, orchestrator } = setup({});
    promote(registry, ledger, manifest({ secrets: [{ name: 'API_TOKEN', required: true, scope: 'acme' }] }), passingScan);
    const run = await orchestrator.run(orchestrator.plan(task()));
    expect(run.status).toBe('blocked');
    expect(run.failure).toMatch(/approval missing/);
  });

  it('runs a high-risk tool once approval is granted', async () => {
    const ledger = new EvidenceLedger();
    const registry = new ToolRegistry(ledger);
    const orchestrator = new Orchestrator({
      registry,
      ledger,
      executor: executor({ 'acme/extractor': { ok: true, output: { text: 'hello', length: 5 } } }),
      approvals: () => true,
    });
    promote(registry, ledger, manifest({ secrets: [{ name: 'API_TOKEN', required: true, scope: 'acme' }] }));
    const run = await orchestrator.run(orchestrator.plan(task()));
    expect(run.status).toBe('verified');
  });

  it('asks for approval for every candidate, so a high-risk fallback cannot ride on the primary', async () => {
    const ledger = new EvidenceLedger();
    const registry = new ToolRegistry(ledger);
    const asked: string[] = [];
    const ran: string[] = [];
    const orchestrator = new Orchestrator({
      registry,
      ledger,
      executor: {
        async execute({ tool }) {
          ran.push(tool.manifest.id);
          return tool.manifest.id === 'acme/first'
            ? { ok: false, detail: 'crashed', measuredDigest: tool.manifest.source.digest, durationMs: 1 }
            : { ok: true, output: { text: 'hello', length: 5 }, detail: '', measuredDigest: tool.manifest.source.digest, durationMs: 1 };
        },
      },
      approvals: ({ tool }) => {
        asked.push(tool.manifest.id);
        return tool.manifest.id === 'acme/first' ? { granted: true, detail: 'ok', approvalId: 'appr-1' } : { granted: false, detail: 'not approved for this tool' };
      },
    });
    const secrets = [{ name: 'API_TOKEN', required: true, scope: 'acme' }];
    promote(registry, ledger, manifest({ id: 'acme/first', secrets }));
    promote(registry, ledger, manifest({ id: 'acme/second', secrets }));
    const run = await orchestrator.run(orchestrator.plan(task()));
    expect(asked).toEqual(['acme/first', 'acme/second']);
    expect(ran).toEqual(['acme/first']);
    expect(run.status).not.toBe('verified');
    expect(run.approvals).toEqual(['appr-1']);
  });

  it('stops before running anything while the kill switch is engaged', async () => {
    let ran = 0;
    const ledger = new EvidenceLedger();
    const registry = new ToolRegistry(ledger);
    const orchestrator = new Orchestrator({
      registry,
      ledger,
      executor: { async execute({ tool }) { ran += 1; return { ok: true, output: { text: 'a', length: 1 }, detail: '', measuredDigest: tool.manifest.source.digest, durationMs: 1 }; } },
      halted: () => 'incident drill',
    });
    promote(registry, ledger, manifest());
    const run = await orchestrator.run(orchestrator.plan(task()));
    expect(ran).toBe(0);
    expect(run.status).toBe('cancelled');
    expect(run.cancellation).toMatchObject({ killSwitch: true, reason: 'incident drill' });
  });

  it('retries the configured number of times before falling through', async () => {
    let calls = 0;
    const ledger = new EvidenceLedger();
    const registry = new ToolRegistry(ledger);
    const orchestrator = new Orchestrator({
      registry,
      ledger,
      executor: {
        async execute({ tool }) {
          calls += 1;
          return calls < 3
            ? { ok: false, detail: 'flaky', measuredDigest: tool.manifest.source.digest, durationMs: 1 }
            : { ok: true, output: { text: 'hello', length: 5 }, detail: '', measuredDigest: tool.manifest.source.digest, durationMs: 1 };
        },
      },
    });
    promote(registry, ledger, manifest());
    const run = await orchestrator.run(
      orchestrator.plan(task({ steps: [{ capability: 'text.extract', input: { text: 'hello' }, retries: 2 }] })),
    );
    expect(run.status).toBe('verified');
    expect(run.steps[0]!.attempts).toHaveLength(3);
  });

  it('rejects an input that violates the contract before executing anything', async () => {
    const { ledger, registry, orchestrator } = setup({});
    promote(registry, ledger, manifest());
    const run = await orchestrator.run(orchestrator.plan(task({ steps: [{ capability: 'text.extract', input: { text: '' } }] })));
    expect(run.status).toBe('failed');
    expect(run.failure).toMatch(/invalid input/);
  });

  it('validates nested contracts strictly', () => {
    expect(() => validateContract(extractContract.output, { text: 'x', length: 1 }, '$')).not.toThrow();
    expect(() => validateContract(extractContract.output, { text: 'x', length: 1, extra: true }, '$')).toThrow(ContractError);
    expect(() => validateContract(extractContract.output, { text: 'x', length: -1 }, '$')).toThrow(/below 0/);
    expect(() => validateContract(extractContract.output, { length: 1 }, '$')).toThrow(/required/);
  });

  it('enforces the deadline even when the executor never settles', async () => {
    const ledger = new EvidenceLedger();
    const registry = new ToolRegistry(ledger);
    const orchestrator = new Orchestrator({
      registry,
      ledger,
      executor: {
        // Deliberately ignores the AbortSignal and never resolves.
        execute: () => new Promise<never>(() => {}),
      },
    });
    promote(registry, ledger, manifest());
    const started = Date.now();
    const run = await orchestrator.run(
      orchestrator.plan(task({ steps: [{ capability: 'text.extract', input: { text: 'hello' }, timeoutMs: 100 }] })),
    );
    expect(run.status).toBe('failed');
    expect(run.steps[0]!.attempts[0]!.outcome).toBe('timeout');
    expect(Date.now() - started).toBeLessThan(2_000);
  });

  it('never plans a disabled tool', async () => {
    const ledger = new EvidenceLedger();
    const registry = new ToolRegistry(ledger, { operators: ['ops'] });
    const orchestrator = new Orchestrator({ registry, ledger, executor: executor({}) });
    promote(registry, ledger, manifest());
    const operator = ledger.append({
      kind: 'operator',
      phase: 'verified',
      subject: 'acme/extractor',
      artifactDigest: null,
      issuer: 'ops',
    });
    registry.transition({ id: 'acme/extractor', to: 'disabled', evidenceId: operator.id, actor: 'ops' });
    const plan = orchestrator.plan(task());
    expect(plan.steps[0]!.toolId).toBeNull();
    expect(plan.refusals[0]!.reason).toMatch(/declared by acme\/extractor:disabled/);
  });
});
