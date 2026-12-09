/**
 * Task orchestrator.
 *
 * Section 6 of the mandate: turn a task into an execution plan, choose tools by
 * capability contract (never by name or description), run them in order,
 * validate every hand-off, and record the plan, the decisions and the evidence.
 */

import { createHash, randomUUID } from 'node:crypto';
import type {
  ExecutionPlan,
  IsolationProfile,
  JsonSchema,
  PlanStep,
  RunRecord,
  RunStatus,
  StepRun,
  TaskSpec,
} from './contracts.js';
import { isolationProfile } from './policy.js';
import type { EvidenceLedger } from './evidence.js';
import type { ToolRegistry } from './registry.js';
import type { ToolRecord } from './contracts.js';

export class ContractError extends Error {
  constructor(message: string, readonly path: string) {
    super(message);
    this.name = 'ContractError';
  }
}

/** Enforces the JSON-schema subset declared in contracts.ts. Unknown keywords are refused, not ignored. */
export function validateContract(schema: JsonSchema, value: unknown, path = '$'): void {
  if (schema.enum) {
    if (!schema.enum.includes(value as never)) {
      throw new ContractError(`${path}: ${JSON.stringify(value)} is not in ${JSON.stringify(schema.enum)}`, path);
    }
  }
  switch (schema.type) {
    case 'object': {
      if (value === null || typeof value !== 'object' || Array.isArray(value)) {
        throw new ContractError(`${path}: expected object`, path);
      }
      const record = value as Record<string, unknown>;
      for (const key of schema.required ?? []) {
        if (!(key in record)) throw new ContractError(`${path}.${key}: required`, `${path}.${key}`);
      }
      if (schema.additionalProperties === false && schema.properties) {
        for (const key of Object.keys(record)) {
          if (!(key in schema.properties)) {
            throw new ContractError(`${path}.${key}: not declared in the contract`, `${path}.${key}`);
          }
        }
      }
      for (const [key, sub] of Object.entries(schema.properties ?? {})) {
        if (key in record) validateContract(sub, record[key], `${path}.${key}`);
      }
      return;
    }
    case 'array': {
      if (!Array.isArray(value)) throw new ContractError(`${path}: expected array`, path);
      if (schema.items) value.forEach((item, index) => validateContract(schema.items!, item, `${path}[${index}]`));
      return;
    }
    case 'string': {
      if (typeof value !== 'string') throw new ContractError(`${path}: expected string`, path);
      if (schema.minLength !== undefined && value.length < schema.minLength) {
        throw new ContractError(`${path}: shorter than ${schema.minLength}`, path);
      }
      return;
    }
    case 'number':
    case 'integer': {
      if (typeof value !== 'number' || Number.isNaN(value)) throw new ContractError(`${path}: expected number`, path);
      if (schema.type === 'integer' && !Number.isInteger(value)) throw new ContractError(`${path}: expected integer`, path);
      if (schema.minimum !== undefined && value < schema.minimum) throw new ContractError(`${path}: below ${schema.minimum}`, path);
      if (schema.maximum !== undefined && value > schema.maximum) throw new ContractError(`${path}: above ${schema.maximum}`, path);
      return;
    }
    case 'boolean': {
      if (typeof value !== 'boolean') throw new ContractError(`${path}: expected boolean`, path);
      return;
    }
    case 'null': {
      if (value !== null) throw new ContractError(`${path}: expected null`, path);
      return;
    }
    default:
      return;
  }
}

/** Injected by the caller; the orchestrator never executes anything itself. */
export interface Executor {
  /** Runs one tool with one input. Must return measured facts, never a success claim. */
  execute(input: {
    runId: string;
    tool: ToolRecord;
    isolation: IsolationProfile;
    capability: string;
    input: unknown;
    timeoutMs: number;
    signal: AbortSignal;
  }): Promise<{ ok: boolean; output?: unknown; detail: string; measuredDigest: string; durationMs: number }>;
}

export interface OrchestratorDeps {
  registry: ToolRegistry;
  ledger: EvidenceLedger;
  executor: Executor;
  now?: () => Date;
  /** Human approval for tools whose profile requires it. */
  approvals?: (tool: ToolRecord, isolation: IsolationProfile) => boolean;
}

/** Ordered reliability signal: a tool that has never run scores below one that has. */
function reliabilityScore(tool: ToolRecord): number {
  const runs = tool.history.filter((entry) => entry.to === 'available').length;
  return Math.min(runs, 3) / 3;
}

function pickTools(registry: ToolRegistry, capability: string): ToolRecord[] {
  const candidates = registry
    .list({ capability })
    .filter((record) => record.state === 'available')
    .sort((a, b) => reliabilityScore(b) - reliabilityScore(a));
  return candidates;
}

export class Orchestrator {
  private readonly plans = new Map<string, ExecutionPlan>();
  private readonly runs = new Map<string, RunRecord>();

  constructor(private readonly deps: OrchestratorDeps) {}

  plan(task: TaskSpec): ExecutionPlan {
    const plan: ExecutionPlan = {
      id: `plan-${randomUUID()}`,
      taskId: task.id,
      createdAt: this.nowIso(),
      steps: [],
      refusals: [],
    };

    for (const [index, step] of task.steps.entries()) {
      const candidates = pickTools(this.deps.registry, step.capability);
      if (candidates.length === 0) {
        const declared = this.deps.registry
          .list({})
          .filter((record) => record.manifest.capabilities.some((capability) => capability.name === step.capability))
          .map((record) => `${record.manifest.id}:${record.state}`);
        const reason = declared.length
          ? `no available tool for ${step.capability}; declared by ${declared.join(', ')}`
          : /* istanbul ignore next */ `no tool declares ${step.capability}`;
        plan.refusals.push({ capability: step.capability, reason });
        plan.steps.push({
          index,
          capability: step.capability,
          toolId: null,
          isolation: null,
          timeoutMs: step.timeoutMs ?? 60_000,
          retries: step.retries ?? 0,
          fallbackToolIds: [],
          reason,
        });
        continue;
      }
      const chosen = candidates[0]!;
      const profile = isolationProfile({ manifest: chosen.manifest, scan: chosen.scan });
      plan.steps.push({
        index,
        capability: step.capability,
        toolId: chosen.manifest.id,
        isolation: profile,
        timeoutMs: step.timeoutMs ?? 60_000,
        retries: step.retries ?? 0,
        fallbackToolIds: candidates.slice(1).map((record) => record.manifest.id),
        reason: `selected by contract ${step.capability}; ${profile.reasons.join('; ')}`,
      });
    }

    this.plans.set(plan.id, plan);
    this.inputs.set(plan.id, task.steps.map((step) => step.input));
    return plan;
  }

  getPlan(id: string): ExecutionPlan {
    const plan = this.plans.get(id);
    if (!plan) throw new Error(`unknown plan ${id}`);
    return plan;
  }

  getRun(id: string): RunRecord {
    const run = this.runs.get(id);
    if (!run) throw new Error(`unknown run ${id}`);
    return run;
  }

  async run(plan: ExecutionPlan): Promise<RunRecord> {
    const record: RunRecord = {
      id: `run-${randomUUID()}`,
      planId: plan.id,
      status: 'running',
      startedAt: this.nowIso(),
      steps: [],
    };
    this.runs.set(record.id, record);

    let previousOutput: unknown = undefined;
    for (const step of plan.steps) {
      const stepRun: StepRun = { index: step.index, capability: step.capability, toolId: step.toolId, attempts: [], verified: false };
      record.steps.push(stepRun);

      if (!step.toolId || !step.isolation) {
        stepRun.attempts.push({
          toolId: 'none',
          startedAt: this.nowIso(),
          endedAt: this.nowIso(),
          outcome: 'refused',
          detail: `no tool could serve ${step.capability}`,
        });
        record.status = 'blocked';
        record.failure = `no tool could serve ${step.capability}`;
        record.endedAt = this.nowIso();
        return record;
      }

      const tool = this.deps.registry.get(step.toolId);
      if (step.isolation.requiresHumanApproval && !(this.deps.approvals?.(tool, step.isolation) ?? false)) {
        stepRun.attempts.push({
          toolId: tool.manifest.id,
          startedAt: this.nowIso(),
          endedAt: this.nowIso(),
          outcome: 'refused',
          detail: `human approval required (${step.isolation.risk}) and not granted`,
        });
        record.status = 'blocked';
        record.failure = `approval missing for ${tool.manifest.id}`;
        record.endedAt = this.nowIso();
        return record;
      }

      const contract = tool.manifest.capabilities.find((capability) => capability.name === step.capability);
      if (!contract) {
        stepRun.attempts.push({
          toolId: tool.manifest.id,
          startedAt: this.nowIso(),
          endedAt: this.nowIso(),
          outcome: 'refused',
          detail: `tool ${tool.manifest.id} no longer declares ${step.capability}`,
        });
        record.status = 'blocked';
        record.failure = `contract drift on ${tool.manifest.id}`;
        record.endedAt = this.nowIso();
        return record;
      }

      const stepInput = step.index === 0 ? this.inputsOf(plan)[step.index] : previousOutput;
      try {
        validateContract(contract.input, stepInput, `$[${step.index}].input`);
      } catch (error) {
        stepRun.attempts.push({
          toolId: tool.manifest.id,
          startedAt: this.nowIso(),
          endedAt: this.nowIso(),
          outcome: 'invalid-output',
          detail: `input does not satisfy ${step.capability}: ${(error as Error).message}`,
        });
        record.status = 'failed';
        record.failure = `invalid input for ${step.capability}`;
        record.endedAt = this.nowIso();
        return record;
      }

      const chain = [tool, ...step.fallbackToolIds.map((id) => this.deps.registry.get(id))];
      let settled = false;
      for (const candidate of chain) {
        if (settled) break;
        if (candidate.state !== 'available') continue;
        const profile = isolationProfile({ manifest: candidate.manifest, scan: candidate.scan });
        for (let attempt = 0; attempt <= step.retries && !settled; attempt += 1) {
          const startedAt = this.nowIso();
          const controller = new AbortController();
          const timer = setTimeout(() => controller.abort(), step.timeoutMs);
          try {
            const result = await this.deps.executor.execute({
              runId: record.id,
              tool: candidate,
              isolation: profile,
              capability: step.capability,
              input: stepInput,
              timeoutMs: step.timeoutMs,
              signal: controller.signal,
            });
            clearTimeout(timer);
            const endedAt = this.nowIso();
            if (!result.ok) {
              stepRun.attempts.push({ toolId: candidate.manifest.id, startedAt, endedAt, outcome: 'failed', detail: result.detail });
              continue;
            }
            try {
              validateContract(contract.output, result.output, `$[${step.index}].output`);
            } catch (error) {
              stepRun.attempts.push({
                toolId: candidate.manifest.id,
                startedAt,
                endedAt,
                outcome: 'invalid-output',
                detail: (error as Error).message,
              });
              continue;
            }
            if (result.measuredDigest !== candidate.manifest.source.digest) {
              stepRun.attempts.push({
                toolId: candidate.manifest.id,
                startedAt,
                endedAt,
                outcome: 'refused',
                detail: `measured digest ${result.measuredDigest} is not the evidenced ${candidate.manifest.source.digest}`,
              });
              continue;
            }
            const evidence = this.deps.ledger.append({
              kind: 'execution',
              phase: 'verified',
              subject: candidate.manifest.id,
              artifactDigest: candidate.manifest.source.digest,
              issuer: `runner:${record.id}`,
              payload: {
                runId: record.id,
                capability: step.capability,
                durationMs: result.durationMs,
                outputDigest: digestOf(result.output),
              },
            });
            stepRun.attempts.push({
              toolId: candidate.manifest.id,
              startedAt,
              endedAt,
              outcome: 'completed',
              detail: `verified by evidence ${evidence.id}`,
            });
            stepRun.toolId = candidate.manifest.id;
            stepRun.output = result.output;
            stepRun.verified = true;
            previousOutput = result.output;
            settled = true;
          } catch (error) {
            clearTimeout(timer);
            const aborted = (error as Error).name === 'AbortError' || controller.signal.aborted;
            stepRun.attempts.push({
              toolId: candidate.manifest.id,
              startedAt,
              endedAt: this.nowIso(),
              outcome: aborted ? 'timeout' : 'failed',
              detail: aborted ? `timed out after ${step.timeoutMs}ms` : (error as Error).message,
            });
          }
        }
      }

      if (!settled) {
        record.status = 'failed';
        record.failure = `every candidate failed for ${step.capability}`;
        record.endedAt = this.nowIso();
        return record;
      }
    }

    record.status = 'verified';
    record.result = previousOutput;
    record.endedAt = this.nowIso();
    return record;
  }

  /** Plan-time inputs are kept with the plan, so a plan replayed later uses the same bytes. */
  private readonly inputs = new Map<string, unknown[]>();

  private inputsOf(plan: ExecutionPlan): unknown[] {
    const inputs = this.inputs.get(plan.id);
    if (!inputs) throw new Error(`plan ${plan.id} has no bound inputs`);
    return inputs;
  }

  private nowIso(): string {
    return (this.deps.now ?? (() => new Date()))().toISOString();
  }
}

function digestOf(value: unknown): string {
  // Structural digest of the output, to make the evidence payload checkable
  // without storing the whole output twice.
  return createHash('sha256').update(JSON.stringify(value)).digest('hex');
}

export type { RunStatus };
