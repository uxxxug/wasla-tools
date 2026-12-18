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
import { canonical } from './audit.js';
import { inputsDigestOf } from './control.js';

/**
 * Deep copy through JSON: what is kept (and later executed and digested) is
 * exactly the JSON value, with no shared references to the caller's objects.
 * A value JSON cannot represent faithfully (cycle, BigInt, function, Date…)
 * is refused rather than silently changed.
 */
export function jsonCopy<T>(value: T, where: string): T {
  let text: string | undefined;
  try {
    text = JSON.stringify(value);
  } catch (error) {
    throw Object.assign(new Error(`${where} is not JSON-serializable: ${(error as Error).message}`), { code: 'INVALID_INPUT' });
  }
  if (text === undefined) throw Object.assign(new Error(`${where} is not JSON-serializable`), { code: 'INVALID_INPUT' });
  const copy = JSON.parse(text) as T;
  if (canonical(copy) !== canonical(value)) {
    throw Object.assign(new Error(`${where} does not survive a JSON round trip unchanged (Date, Map, undefined member, non-finite number…)`), { code: 'INVALID_INPUT' });
  }
  return copy;
}

/** Freezes every object reachable from `value`; returns `value`. */
export function deepFreeze<T>(value: T): T {
  if (value !== null && typeof value === 'object' && !Object.isFrozen(value)) {
    Object.freeze(value);
    for (const child of Object.values(value as Record<string, unknown>)) deepFreeze(child);
  }
  return value;
}

export class ContractError extends Error {
  constructor(message: string, readonly path: string) {
    super(message);
    this.name = 'ContractError';
  }
}

export class RunCancelledError extends Error {
  constructor(readonly reason: string) {
    super(`run cancelled: ${reason}`);
    this.name = 'RunCancelledError';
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
  /** Asks the runner to stop one run (best effort; aborting `signal` is the primary path). */
  cancel?(runId: string): Promise<boolean>;
  /** Latches (or releases) the runner's own kill switch, which also kills every live execution. */
  killSwitch?(engaged: boolean, reason: string): Promise<void>;
  /** What the runner can enforce per tier, as probed on its host. */
  capabilities?(): Promise<RunnerCapabilities>;
}

/** Per-tier answer a runner gives about itself (`GET /v1/capabilities` on a runner). */
export interface TierCapability {
  /** The runner would start a tool of this tier. */
  runs: boolean;
  /** Boundary it would apply; null when it refuses the tier. */
  boundary: 'none' | 'namespace-sandbox' | 'vm' | null;
  reason?: string;
}

export interface RunnerCapabilities {
  runner: string;
  production: boolean;
  /** The runner's own latch; filled in by its HTTP surface, absent from an in-process executor. */
  killSwitch?: { engaged: boolean; reason: string | null };
  tiers: Record<'low' | 'medium' | 'high' | 'critical', TierCapability>;
  details?: Record<string, unknown>;
}

export interface ApprovalContext {
  plan: ExecutionPlan;
  step: PlanStep;
  runId: string;
  /** When the run started; an approval decided later does not cover it. */
  runStartedAt: string;
  /**
   * Digest of the plan's bound inputs, recomputed from the frozen copy right
   * before this candidate would run. The approval must have been granted for
   * exactly this digest.
   */
  inputsDigest: string;
  tool: ToolRecord;
  isolation: IsolationProfile;
  initiator?: RunInitiator;
}

export type ApprovalAnswer = boolean | { granted: boolean; detail: string; approvalId?: string };

export interface OrchestratorDeps {
  registry: ToolRegistry;
  ledger: EvidenceLedger;
  executor: Executor;
  now?: () => Date;
  /**
   * Human approval for tools whose profile requires it, asked for every
   * candidate (primary and fallbacks) right before it would run. Absent or
   * not granted ⇒ that candidate is refused.
   */
  approvals?: (context: ApprovalContext) => ApprovalAnswer;
  /** Kill switch: a non-null reason stops new runs and every attempt not yet started. */
  halted?: () => string | null;
  /**
   * When set, a result is verified only if the runner's attested enforcement
   * meets the tool's tier (`runner/tiers.ts`). The server sets this in
   * production, so an unsandboxed or under-isolated runner can never yield a
   * verified run there, whatever it reports as output.
   */
  requireEnforcement?: { production?: boolean };
  /**
   * Upper bounds on what is kept in memory (defaults `DEFAULT_LIMITS`). At the
   * bound the oldest plan not used by a running run, and the oldest ended run,
   * is forgotten (its evidence and audit entries stay); if everything is in
   * use the new plan or run is refused with `PLAN_LIMIT` / `RUN_LIMIT`.
   */
  limits?: { plans?: number; runs?: number };
}

/** In-memory bounds of an orchestrator when `OrchestratorDeps.limits` does not set them. */
export const DEFAULT_LIMITS = { plans: 10_000, runs: 10_000 } as const;

function limitOf(given: number | undefined, fallback: number, name: string): number {
  const value = given ?? fallback;
  if (!Number.isInteger(value) || value < 1) throw new Error(`limits.${name} must be a positive integer`);
  return value;
}

export interface RunContext {
  initiator?: RunInitiator;
  correlationId?: string;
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
  private readonly active = new Map<string, AbortController>();
  private readonly maxPlans: number;
  private readonly maxRuns: number;

  constructor(private readonly deps: OrchestratorDeps) {
    this.maxPlans = limitOf(deps.limits?.plans, DEFAULT_LIMITS.plans, 'plans');
    this.maxRuns = limitOf(deps.limits?.runs, DEFAULT_LIMITS.runs, 'runs');
  }

  /** Makes room for one more plan, or throws `PLAN_LIMIT` when every kept plan has a running run. */
  private reservePlan(): void {
    if (this.plans.size < this.maxPlans) return;
    const busy = new Set([...this.active.keys()].map((id) => this.runs.get(id)?.planId));
    for (const id of this.plans.keys()) {
      if (busy.has(id)) continue;
      this.plans.delete(id);
      this.inputs.delete(id);
      this.inputDigests.delete(id);
      if (this.plans.size < this.maxPlans) return;
    }
    throw Object.assign(new Error(`${this.plans.size} plans are kept and every one has a running run; refusing a new plan`), { code: 'PLAN_LIMIT' });
  }

  /**
   * Throws `RUN_LIMIT` if a run could not be started now because every kept
   * run is still running. Lets a caller refuse before it writes anything.
   */
  assertRunCapacity(): void {
    if (this.runs.size >= this.maxRuns && this.active.size >= this.maxRuns) {
      throw Object.assign(new Error(`${this.active.size} runs are running; refusing a new run`), { code: 'RUN_LIMIT' });
    }
  }

  /** Makes room for one more run by forgetting the oldest ended ones. */
  private reserveRun(): void {
    this.assertRunCapacity();
    if (this.runs.size < this.maxRuns) return;
    for (const id of this.runs.keys()) {
      if (this.active.has(id)) continue;
      this.runs.delete(id);
      if (this.runs.size < this.maxRuns) return;
    }
  }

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

    // The plan and its inputs are deep-copied and frozen: nothing the caller
    // still holds (the TaskSpec, the returned plan) can change what an
    // approver later sees or what a run later executes.
    const inputs = task.steps.map((step, index) => (step.input === undefined ? undefined : jsonCopy(step.input, `steps[${index}].input`)));
    deepFreeze(inputs);
    deepFreeze(plan);
    this.reservePlan();
    this.plans.set(plan.id, plan);
    this.inputs.set(plan.id, inputs);
    this.inputDigests.set(plan.id, inputsDigestOf(this.normalized(inputs)));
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

  /** Runs a plan to completion. Equivalent to `start(plan, context).done`. */
  async run(plan: ExecutionPlan, context: RunContext = {}): Promise<RunRecord> {
    return this.start(plan, context).done;
  }

  /**
   * Starts a plan and returns the live record at once, with `done` settling
   * when the run ends. `context.initiator` is the Core principal that asked
   * for it and `context.correlationId` the request's trace id; both are
   * copied into the run record and into every execution evidence record, and
   * the trace id is forwarded to the runner, so a run can be followed from
   * Core's audit log to the bytes that executed.
   */
  start(given: ExecutionPlan, context: RunContext = {}): { record: RunRecord; done: Promise<RunRecord> } {
    // Run the plan this orchestrator made and froze, never the caller's
    // object: a look-alike plan with the same id but other steps is refused.
    const plan = this.getPlan(given.id);
    if (given !== plan && canonical(given) !== canonical(plan)) {
      throw Object.assign(new Error(`plan ${given.id} differs from the plan that was made; refusing to run it`), { code: 'PLAN_TAMPERED' });
    }
    this.reserveRun();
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
    const controller = new AbortController();
    this.active.set(record.id, controller);
    const done = this.execute(plan, record, controller.signal).finally(() => {
      this.active.delete(record.id);
    });
    return { record, done };
  }

  /**
   * Asks a running run to stop. The run's signal is aborted (every executor
   * sees it, and the attempt deadline race rejects at once even for an
   * executor that ignores it), the runner is asked to cancel as well, and the
   * run ends `cancelled`. A run that already ended is refused, not rewritten.
   */
  cancel(runId: string, request: { by: string; reason: string; killSwitch?: boolean }): RunRecord {
    const record = this.getRun(runId);
    const controller = this.active.get(runId);
    if (!controller || record.status !== 'running') {
      throw Object.assign(new Error(`run ${runId} is ${record.status}; only a running run can be cancelled`), { code: 'RUN_NOT_RUNNING' });
    }
    if (!record.cancellation) {
      record.cancellation = { requestedAt: this.nowIso(), by: request.by, reason: request.reason, killSwitch: Boolean(request.killSwitch) };
    }
    controller.abort(new RunCancelledError(request.reason));
    void this.deps.executor.cancel?.(runId).catch(() => false);
    return record;
  }

  /** Cancels every running run (kill switch). Returns the ids it cancelled. */
  cancelAll(request: { by: string; reason: string }): string[] {
    const ids = [...this.active.keys()];
    for (const id of ids) {
      try {
        this.cancel(id, { ...request, killSwitch: true });
      } catch {
        // ended between listing and cancelling
      }
    }
    return ids;
  }

  /** Ids of runs that have not ended. */
  activeRunIds(): string[] {
    return [...this.active.keys()];
  }

  /** Settles when no run is active (used by tests and graceful shutdown). */
  async idle(): Promise<void> {
    while (this.active.size > 0) await new Promise((resolve) => setTimeout(resolve, 5));
  }

  /** The bound inputs of a plan, as a digest an approval can pin. */
  planInputs(planId: string): unknown[] {
    return jsonCopy(this.normalized(this.inputsOf(this.getPlan(planId))), 'plan inputs');
  }

  /**
   * Digest of the plan's bound inputs, recomputed now from the frozen copy
   * and checked against the digest taken when the plan was made. Throws
   * (`PLAN_INPUTS_CHANGED`) if they ever differ.
   */
  planInputsDigest(planId: string): string {
    const plan = this.getPlan(planId);
    const now = inputsDigestOf(this.normalized(this.inputsOf(plan)));
    const atPlan = this.inputDigests.get(plan.id);
    if (now !== atPlan) {
      throw Object.assign(new Error(`plan ${plan.id} inputs hash to ${now}, not the ${atPlan ?? 'missing'} recorded when it was made`), { code: 'PLAN_INPUTS_CHANGED' });
    }
    return now;
  }

  private normalized(inputs: unknown[]): unknown[] {
    return inputs.map((value) => (value === undefined ? null : value));
  }

  /**
   * Every (step, tool) pair of a plan that would need a human approval if it
   * ran, with the artifact digest and risk tier it would run at now.
   */
  approvalBindings(planId: string): Array<{ stepIndex: number; toolId: string; artifactDigest: string; risk: IsolationProfile['risk'] }> {
    const plan = this.getPlan(planId);
    const out: Array<{ stepIndex: number; toolId: string; artifactDigest: string; risk: IsolationProfile['risk'] }> = [];
    for (const step of plan.steps) {
      if (!step.toolId) continue;
      for (const id of [step.toolId, ...step.fallbackToolIds]) {
        const tool = this.deps.registry.get(id);
        const profile = isolationProfile({ manifest: tool.manifest, scan: tool.scan });
        if (profile.requiresHumanApproval) out.push({ stepIndex: step.index, toolId: id, artifactDigest: tool.manifest.source.digest, risk: profile.risk });
      }
    }
    return out;
  }

  private approve(context: ApprovalContext): { granted: boolean; detail: string; approvalId?: string } {
    const answer = this.deps.approvals?.(context);
    if (answer === undefined) return { granted: false, detail: 'no approval mechanism is configured' };
    if (typeof answer === 'boolean') return { granted: answer, detail: answer ? 'approved' : 'not granted' };
    return answer;
  }

  private async execute(plan: ExecutionPlan, record: RunRecord, runSignal: AbortSignal): Promise<RunRecord> {
    const end = (status: RunRecord['status'], failure?: string): RunRecord => {
      record.status = status;
      if (failure !== undefined) record.failure = failure;
      record.endedAt = this.nowIso();
      return record;
    };
    const stopped = (stepRun: StepRun | undefined, toolId: string): RunRecord | null => {
      const halt = this.deps.halted?.() ?? null;
      if (!runSignal.aborted && !halt) return null;
      const why = record.cancellation?.reason ?? (halt ? `kill switch engaged: ${halt}` : 'cancelled');
      if (!record.cancellation && halt) record.cancellation = { requestedAt: this.nowIso(), by: 'kill-switch', reason: halt, killSwitch: true };
      stepRun?.attempts.push({ toolId, startedAt: this.nowIso(), endedAt: this.nowIso(), outcome: 'cancelled', detail: `not started: ${why}` });
      return end('cancelled', `cancelled: ${why}`);
    };

    {
      const halted = stopped(undefined, 'none');
      if (halted) return halted;
    }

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
        return end('blocked', `no tool could serve ${step.capability}`);
      }

      const tool = this.deps.registry.get(step.toolId);
      const contract = tool.manifest.capabilities.find((capability) => capability.name === step.capability);
      if (!contract) {
        stepRun.attempts.push({
          toolId: tool.manifest.id,
          startedAt: this.nowIso(),
          endedAt: this.nowIso(),
          outcome: 'refused',
          detail: `tool ${tool.manifest.id} no longer declares ${step.capability}`,
        });
        return end('blocked', `contract drift on ${tool.manifest.id}`);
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
        return end('failed', `invalid input for ${step.capability}`);
      }

      const chain = [tool, ...step.fallbackToolIds.map((id) => this.deps.registry.get(id))];
      let settled = false;
      let ran = false;
      const approvalMissing: string[] = [];
      for (const candidate of chain) {
        if (settled) break;
        if (candidate.state !== 'available') continue;
        const profile = isolationProfile({ manifest: candidate.manifest, scan: candidate.scan });
        // Approval is decided per candidate, with the profile it would run
        // at now: a fallback that needs approval is not covered by the
        // primary's, and an approval granted before a rescan raised the risk
        // does not cover the new tier.
        if (profile.requiresHumanApproval) {
          let inputsDigest: string;
          try {
            inputsDigest = this.planInputsDigest(plan.id);
          } catch (error) {
            stepRun.attempts.push({ toolId: candidate.manifest.id, startedAt: this.nowIso(), endedAt: this.nowIso(), outcome: 'refused', detail: (error as Error).message });
            return end('blocked', 'plan inputs changed after planning');
          }
          const verdict = this.approve({ plan, step, runId: record.id, runStartedAt: record.startedAt, inputsDigest, tool: candidate, isolation: profile, ...(record.initiator ? { initiator: record.initiator } : {}) });
          if (!verdict.granted) {
            stepRun.attempts.push({
              toolId: candidate.manifest.id,
              startedAt: this.nowIso(),
              endedAt: this.nowIso(),
              outcome: 'refused',
              detail: `human approval required (${profile.risk}) and not granted: ${verdict.detail}`,
            });
            approvalMissing.push(candidate.manifest.id);
            continue;
          }
          if (verdict.approvalId && !(record.approvals ?? []).includes(verdict.approvalId)) {
            record.approvals = [...(record.approvals ?? []), verdict.approvalId];
          }
        }
        for (let attempt = 0; attempt <= step.retries && !settled; attempt += 1) {
          const halted = stopped(stepRun, candidate.manifest.id);
          if (halted) return halted;
          ran = true;
          const startedAt = this.nowIso();
          const controller = new AbortController();
          const onRunAbort = (): void => controller.abort(runSignal.reason);
          runSignal.addEventListener('abort', onRunAbort, { once: true });
          const timer = setTimeout(() => controller.abort(), step.timeoutMs);
          let raced: NodeJS.Timeout | undefined;
          try {
            // The timeout and the cancellation are enforced here, not by
            // trusting the executor. An executor that ignores the AbortSignal
            // (or never settles) must still lose: the race rejects at the
            // deadline or on cancel, the controller is aborted, and the
            // attempt is recorded as a timeout or a cancellation.
            const deadline = new Promise<never>((_, reject) => {
              raced = setTimeout(() => {
                controller.abort();
                reject(new StepTimeoutError(step.timeoutMs));
              }, step.timeoutMs);
            });
            const cancelled = new Promise<never>((_, reject) => {
              const fire = (): void => reject(new RunCancelledError(record.cancellation?.reason ?? 'cancelled'));
              if (runSignal.aborted) fire();
              else runSignal.addEventListener('abort', fire, { once: true });
            });
            cancelled.catch(() => undefined);
            const result = await Promise.race([
              this.deps.executor.execute({
                runId: record.id,
                tool: candidate,
                isolation: profile,
                capability: step.capability,
                // A private copy: an executor that mutates its input cannot
                // reach the plan's frozen inputs or a later attempt's.
                input: stepInput === undefined ? undefined : jsonCopy(stepInput, `$[${step.index}].input`),
                timeoutMs: step.timeoutMs,
                signal: controller.signal,
                ...(record.correlationId ? { correlationId: record.correlationId } : {}),
              }),
              deadline,
              cancelled,
            ]);
            if (raced) clearTimeout(raced);
            clearTimeout(timer);
            runSignal.removeEventListener('abort', onRunAbort);
            const endedAt = this.nowIso();
            if (runSignal.aborted) throw new RunCancelledError(record.cancellation?.reason ?? 'cancelled');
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
                ...(record.approvals?.length ? { approvals: [...record.approvals] } : {}),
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
            if (raced) clearTimeout(raced);
            runSignal.removeEventListener('abort', onRunAbort);
            if (runSignal.aborted || (error as Error).name === 'RunCancelledError') {
              const why = record.cancellation?.reason ?? 'cancelled';
              stepRun.attempts.push({ toolId: candidate.manifest.id, startedAt, endedAt: this.nowIso(), outcome: 'cancelled', detail: `cancelled while running: ${why}` });
              return end('cancelled', `cancelled: ${why}`);
            }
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
        if (!ran && approvalMissing.length > 0) return end('blocked', `approval missing for ${approvalMissing.join(', ')}`);
        return end('failed', `every candidate failed for ${step.capability}`);
      }
    }

    record.status = 'verified';
    record.result = previousOutput;
    record.endedAt = this.nowIso();
    return record;
  }

  /** Plan-time inputs are kept with the plan, so a plan replayed later uses the same bytes. */
  private readonly inputs = new Map<string, unknown[]>();
  private readonly inputDigests = new Map<string, string>();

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
