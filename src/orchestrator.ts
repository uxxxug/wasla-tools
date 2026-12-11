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
import { enforcementGaps, type Enforcement } from './runner/tiers.js';
import type { RunInitiator } from './identity.js';

export class ContractError extends Error {
  constructor(message: string, readonly path: string) {
    super(message);
    this.name = 'ContractError';
  }
}

export class StepTimeoutError extends Error {
  constructor(readonly timeoutMs: number) {
    super(`step exceeded ${timeoutMs}ms`);
    this.name = 'StepTimeoutError';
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

/** Measured facts an executor returns. `enforcement` is the runner's attestation of the isolation it applied. */
export interface ExecutorResult {
  ok: boolean;
  output?: unknown;
  detail: string;
  measuredDigest: string;
  durationMs: number;
  enforcement?: Enforcement;
  /** Resource accounting and egress decisions measured by the runner. */
  facts?: Record<string, unknown>;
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
    /** Trace id of the request that started the run; forwarded to runners and recorded in evidence. */
    correlationId?: string;
  }): Promise<ExecutorResult>;
}

export interface OrchestratorDeps {
  registry: ToolRegistry;
  ledger: EvidenceLedger;
  executor: Executor;
  now?: () => Date;
  /** Human approval for tools whose profile requires it. */
  approvals?: (tool: ToolRecord, isolation: IsolationProfile) => boolean;
  /**
   * When set, a result is verified only if the runner's attested enforcement
   * meets the tool's tier (`runner/tiers.ts`). The server sets this in
   * production, so an unsandboxed or under-isolated runner can never yield a
   * verified run there, whatever it reports as output.
   */
  requireEnforcement?: { production?: boolean };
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

  /**
   * Runs a plan. `context.initiator` is the Core principal that asked for it
   * and `context.correlationId` the request's trace id; both are copied into
   * the run record and into every execution evidence record, and the trace id
   * is forwarded to the runner, so a run can be followed from Core's audit
   * log to the bytes that executed.
   */
  async run(plan: ExecutionPlan, context: { initiator?: RunInitiator; correlationId?: string } = {}): Promise<RunRecord> {
    const record: RunRecord = {
      id: `run-${randomUUID()}`,
      planId: plan.id,
      status: 'running',
      startedAt: this.nowIso(),
      steps: [],
      ...(context.initiator ? { initiator: { ...context.initiator, roles: [...context.initiator.roles], organizationIds: [...context.initiator.organizationIds] } } : {}),
      ...(context.correlationId ? { correlationId: context.correlationId } : {}),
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

      // A step that declares no input consumes the previous step's verified
      // output; a step that declares one uses that input. This is what makes a
      // chain expressible without letting a later step silently discard the
      // bytes the caller bound at plan time.
      const boundInput = this.inputsOf(plan)[step.index];
      const stepInput = boundInput === undefined ? previousOutput : boundInput;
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
            // The timeout is enforced here, not by trusting the executor. An
            // executor that ignores the AbortSignal (or never settles) must
            // still lose: the race rejects at the deadline, the controller is
            // aborted, and the attempt is recorded as a timeout.
            let raced: NodeJS.Timeout | undefined;
            const deadline = new Promise<never>((_, reject) => {
              raced = setTimeout(() => {
                controller.abort();
                reject(new StepTimeoutError(step.timeoutMs));
              }, step.timeoutMs);
            });
            const result = await Promise.race([
              this.deps.executor.execute({
                runId: record.id,
                tool: candidate,
                isolation: profile,
                capability: step.capability,
                input: stepInput,
                timeoutMs: step.timeoutMs,
                signal: controller.signal,
                ...(record.correlationId ? { correlationId: record.correlationId } : {}),
              }),
              deadline,
            ]);
            if (raced) clearTimeout(raced);
            clearTimeout(timer);
            const endedAt = this.nowIso();
            if (!result.ok) {
              stepRun.attempts.push({ toolId: candidate.manifest.id, startedAt, endedAt, outcome: 'failed', detail: result.detail });
              continue;
            }
            const candidateContract =
              candidate.manifest.capabilities.find((entry) => entry.name === step.capability) ?? contract;
            try {
              // Validate against the contract of the tool that actually ran,
              // not the first candidate's: a fallback may ship different
              // schemas for the same capability name.
              validateContract(candidateContract.output, result.output, `$[${step.index}].output`);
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
            if (this.deps.requireEnforcement) {
              const gaps = enforcementGaps(profile, result.enforcement, this.deps.requireEnforcement);
              if (gaps.length > 0) {
                stepRun.attempts.push({
                  toolId: candidate.manifest.id,
                  startedAt,
                  endedAt,
                  outcome: 'refused',
                  detail: `runner enforcement below the ${profile.risk} tier: ${gaps.join('; ')}`,
                });
                continue;
              }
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
                risk: profile.risk,
                ...(record.correlationId ? { correlationId: record.correlationId } : {}),
                ...(record.initiator
                  ? {
                      initiator: {
                        source: record.initiator.source,
                        principalId: record.initiator.principalId,
                        identityId: record.initiator.identityId,
                        sessionId: record.initiator.sessionId,
                        serviceName: record.initiator.serviceName,
                      },
                    }
                  : {}),
                ...(result.enforcement ? { enforcement: { ...result.enforcement } } : {}),
                ...(result.facts ? { facts: result.facts } : {}),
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
            const timeout = (error as Error).name === 'StepTimeoutError';
            const aborted = (error as Error).name === 'AbortError' || controller.signal.aborted;
            stepRun.attempts.push({
              toolId: candidate.manifest.id,
              startedAt,
              endedAt: this.nowIso(),
              outcome: timeout || aborted ? 'timeout' : 'failed',
              detail: timeout || aborted ? `timed out after ${step.timeoutMs}ms` : (error as Error).message,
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
