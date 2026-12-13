/**
 * Human control over execution: the central kill switch and human approvals.
 *
 * Kill switch. One persisted latch for the whole plane. While engaged no run
 * starts, no approval is requested or granted, every in-flight run is
 * cancelled, and every configured runner is told to refuse executions until
 * released (`runner/http.ts`). Engaging needs only the plane's admin
 * credential — stopping must never depend on Core being reachable. Releasing
 * needs a Core principal holding `tools.approve` (Core ADR 0033): resuming is
 * the consequential act. The state survives a restart (`store.ts`).
 *
 * Approvals. A tool whose isolation profile says `requiresHumanApproval`
 * (high, critical, unscanned or locally patched — `policy.ts`) never runs on a
 * shared credential. An approval:
 *  - is requested by a Core principal for one plan, and binds every tool that
 *    plan may run for each step (primary and fallbacks) by id, reviewed
 *    artifact digest and risk tier, plus the digest of the plan's bound inputs;
 *  - is decided by a *different* Core principal holding `tools.approve`
 *    (no self-approval: principal and identity must both differ);
 *  - expires (default 15 minutes, at most 24 hours) and is single-use: the
 *    first run that uses it consumes it, and only that run may use it again
 *    for its later steps;
 *  - covers only a run started by the principal who requested it, for the
 *    exact tool bytes and risk it was granted for — a rescan that changes the
 *    risk, a new digest, or a different fallback is not covered.
 * Without a Core verifier there is no principal to bind, so nothing can be
 * approved and every approval-gated tool stays refused (fail closed).
 */

import { createHash, randomUUID } from 'node:crypto';
import { canonical, type AuditActor } from './audit.js';
import type { RiskClass } from './contracts.js';
import type { RunInitiator } from './identity.js';

export class ControlError extends Error {
  constructor(
    message: string,
    readonly status: number,
    readonly code: string,
  ) {
    super(message);
    this.name = 'ControlError';
  }
}

// ---------------------------------------------------------------- kill switch

export interface KillSwitchState {
  engaged: boolean;
  /** Increments on every engage and release, so a stale release cannot race a newer engage. */
  generation: number;
  changedAt: string | null;
  by: AuditActor | null;
  reason: string | null;
}

export const KILL_SWITCH_OFF: KillSwitchState = Object.freeze({ engaged: false, generation: 0, changedAt: null, by: null, reason: null }) as KillSwitchState;

export function isKillSwitchState(value: unknown): value is KillSwitchState {
  if (typeof value !== 'object' || value === null) return false;
  const v = value as Record<string, unknown>;
  return typeof v.engaged === 'boolean' && Number.isInteger(v.generation) && (v.generation as number) >= 0;
}

export class KillSwitch {
  private current: KillSwitchState;

  constructor(
    initial: KillSwitchState | undefined,
    private readonly onChange: () => void = () => {},
    private readonly now: () => Date = () => new Date(),
  ) {
    this.current = initial ? { ...initial } : { ...KILL_SWITCH_OFF };
  }

  state(): KillSwitchState {
    return { ...this.current, ...(this.current.by ? { by: { ...this.current.by } } : {}) };
  }

  get engaged(): boolean {
    return this.current.engaged;
  }

  /**
   * The state an engage/release would produce, without applying it. The
   * server writes the audit entry for exactly this state first, then calls
   * `commit` (write-ahead): a release that cannot be audited never happens.
   */
  prepare(engaged: boolean, by: AuditActor, reason: string): { state: KillSwitchState; changed: boolean } {
    if (this.current.engaged === engaged) return { state: this.state(), changed: false };
    return {
      state: { engaged, generation: this.current.generation + 1, changedAt: this.now().toISOString(), by: { ...by }, reason },
      changed: true,
    };
  }

  /** Applies a prepared state. Refuses a stale one (generation must be exactly the next). */
  commit(next: KillSwitchState): { state: KillSwitchState; changed: boolean } {
    if (next.generation === this.current.generation && next.engaged === this.current.engaged) return { state: this.state(), changed: false };
    if (next.generation !== this.current.generation + 1 || next.engaged === this.current.engaged) {
      throw new ControlError(`stale kill switch change (generation ${next.generation}, current ${this.current.generation})`, 409, 'KILL_SWITCH_STALE');
    }
    this.current = { ...next, ...(next.by ? { by: { ...next.by } } : {}) };
    this.onChange();
    return { state: this.state(), changed: true };
  }

  /** Engaging an engaged switch keeps the original reason and does not bump the generation. */
  engage(by: AuditActor, reason: string): { state: KillSwitchState; changed: boolean } {
    const next = this.prepare(true, by, reason);
    return next.changed ? this.commit(next.state) : next;
  }

  release(by: AuditActor, reason: string): { state: KillSwitchState; changed: boolean } {
    const next = this.prepare(false, by, reason);
    return next.changed ? this.commit(next.state) : next;
  }
}

// ------------------------------------------------------------------ approvals

export interface ApprovalBinding {
  stepIndex: number;
  toolId: string;
  artifactDigest: string;
  risk: RiskClass;
}

export type ApprovalStatus = 'pending' | 'granted' | 'denied' | 'consumed' | 'expired';

export interface ApprovalParty {
  principalId: string;
  identityId: string;
  sessionId: string;
  serviceName: string | null;
}

export interface ApprovalRecord {
  id: string;
  planId: string;
  /** sha256 of the plan's bound inputs: what the approver saw is what will run. */
  inputsDigest: string;
  bindings: ApprovalBinding[];
  status: ApprovalStatus;
  requestedBy: ApprovalParty;
  requestedAt: string;
  expiresAt: string;
  decidedBy?: ApprovalParty;
  decidedAt?: string;
  reason?: string;
  consumedByRun?: string;
  consumedAt?: string;
}

export const DEFAULT_APPROVAL_TTL_MS = 15 * 60_000;
export const MAX_APPROVAL_TTL_MS = 24 * 60 * 60_000;

/**
 * Digest of a plan's bound inputs over the canonical encoding (keys sorted at
 * every depth), so the digest depends on the bytes, not on key order.
 */
export function inputsDigestOf(inputs: unknown[]): string {
  return `sha256:${createHash('sha256').update(canonical(inputs ?? [])).digest('hex')}`;
}

const DIGEST = /^sha256:[0-9a-f]{64}$/;

export function partyOf(initiator: RunInitiator): ApprovalParty {
  return { principalId: initiator.principalId, identityId: initiator.identityId, sessionId: initiator.sessionId, serviceName: initiator.serviceName };
}

export interface ApprovalCheck {
  planId: string;
  runId: string;
  stepIndex: number;
  toolId: string;
  artifactDigest: string;
  risk: RiskClass;
  /**
   * Digest of the inputs the run is about to execute, recomputed by the
   * orchestrator right before the attempt from its frozen copy. Compared with
   * the digest the human approved; any difference refuses.
   */
  inputsDigest: string;
  /** When the run started. An approval decided after the run started does not cover it. */
  runStartedAt: string;
  initiator?: RunInitiator;
}

export interface ApprovalVerdict {
  granted: boolean;
  detail: string;
  approvalId?: string;
  /** True when this check consumed a granted approval (first use by this run). */
  consumed?: boolean;
}

/** Result of `evaluate()`: a verdict plus, when the approval would be consumed, what to commit. */
export interface ApprovalEvaluation extends ApprovalVerdict {
  /** Present when granting needs `consume(approvalId, runId)` to be committed first. */
  pendingConsumption?: { approvalId: string; runId: string };
}

function isRecord(value: unknown): value is ApprovalRecord {
  if (typeof value !== 'object' || value === null) return false;
  const v = value as Record<string, unknown>;
  return typeof v.id === 'string' && typeof v.planId === 'string' && Array.isArray(v.bindings) && typeof v.status === 'string' && typeof v.expiresAt === 'string';
}

export class ApprovalStore {
  private readonly records = new Map<string, ApprovalRecord>();

  constructor(
    initial: unknown[] = [],
    private readonly onChange: () => void = () => {},
    private readonly now: () => Date = () => new Date(),
  ) {
    for (const entry of initial) {
      if (!isRecord(entry)) throw new ControlError('persisted approval is malformed; refusing to load', 500, 'APPROVAL_STATE_INVALID');
      this.records.set(entry.id, JSON.parse(JSON.stringify(entry)) as ApprovalRecord);
    }
  }

  private copy(record: ApprovalRecord): ApprovalRecord {
    return JSON.parse(JSON.stringify(record)) as ApprovalRecord;
  }

  /** Marks pending/granted records past their expiry as expired. Consumed records keep their state. */
  private expire(record: ApprovalRecord): void {
    if ((record.status === 'pending' || record.status === 'granted') && Date.parse(record.expiresAt) <= this.now().getTime()) {
      record.status = 'expired';
      this.onChange();
    }
  }

  request(input: { planId: string; inputsDigest: string; bindings: ApprovalBinding[]; requester: RunInitiator; ttlMs?: number }): ApprovalRecord {
    return this.commitRequest(this.prepareRequest(input));
  }

  /** Validates a request and returns the pending record it would create, without storing it (write-ahead, see `prepareDecision`). */
  prepareRequest(input: { planId: string; inputsDigest: string; bindings: ApprovalBinding[]; requester: RunInitiator; ttlMs?: number }): ApprovalRecord {
    if (input.bindings.length === 0) throw new ControlError(`plan ${input.planId} runs no tool that requires approval`, 409, 'APPROVAL_NOT_REQUIRED');
    if (typeof input.inputsDigest !== 'string' || !DIGEST.test(input.inputsDigest)) {
      throw new ControlError('inputsDigest must be sha256:<64 hex>', 400, 'INVALID_INPUTS_DIGEST');
    }
    const ttl = input.ttlMs ?? DEFAULT_APPROVAL_TTL_MS;
    if (!Number.isInteger(ttl) || ttl < 60_000 || ttl > MAX_APPROVAL_TTL_MS) {
      throw new ControlError(`ttlMs must be an integer between 60000 and ${MAX_APPROVAL_TTL_MS}`, 400, 'INVALID_APPROVAL_TTL');
    }
    const at = this.now();
    return {
      id: `approval-${randomUUID()}`,
      planId: input.planId,
      inputsDigest: input.inputsDigest,
      bindings: input.bindings.map((b) => ({ ...b })),
      status: 'pending',
      requestedBy: partyOf(input.requester),
      requestedAt: at.toISOString(),
      expiresAt: new Date(at.getTime() + ttl).toISOString(),
    };
  }

  /** Stores a record produced by `prepareRequest`. */
  commitRequest(prepared: ApprovalRecord): ApprovalRecord {
    if (this.records.has(prepared.id)) throw new ControlError(`approval ${prepared.id} already exists`, 409, 'APPROVAL_EXISTS');
    if (prepared.status !== 'pending' || !isRecord(prepared)) throw new ControlError('only a pending prepared approval can be stored', 400, 'APPROVAL_STATE_INVALID');
    const record = this.copy(prepared);
    this.records.set(record.id, record);
    this.onChange();
    return this.copy(record);
  }

  get(id: string): ApprovalRecord {
    const record = this.records.get(id);
    if (!record) throw new ControlError(`unknown approval ${id}`, 404, 'UNKNOWN_APPROVAL');
    this.expire(record);
    return this.copy(record);
  }

  list(filter: { status?: ApprovalStatus; planId?: string } = {}): ApprovalRecord[] {
    const out: ApprovalRecord[] = [];
    for (const record of this.records.values()) {
      this.expire(record);
      if (filter.status && record.status !== filter.status) continue;
      if (filter.planId && record.planId !== filter.planId) continue;
      out.push(this.copy(record));
    }
    return out;
  }

  /**
   * Validates a decision and returns the record as it would be after it,
   * without changing anything. The server writes the audit entry for this
   * exact record first and only then calls `commitDecision` (write-ahead).
   */
  prepareDecision(id: string, input: { approver: RunInitiator; decision: 'grant' | 'deny'; reason: string }): ApprovalRecord {
    const record = this.records.get(id);
    if (!record) throw new ControlError(`unknown approval ${id}`, 404, 'UNKNOWN_APPROVAL');
    this.expire(record);
    if (record.status === 'expired') throw new ControlError(`approval ${id} expired at ${record.expiresAt}`, 409, 'APPROVAL_EXPIRED');
    if (record.status !== 'pending') throw new ControlError(`approval ${id} is already ${record.status}`, 409, 'APPROVAL_ALREADY_DECIDED');
    if (input.approver.principalId === record.requestedBy.principalId || input.approver.identityId === record.requestedBy.identityId) {
      throw new ControlError('the requester of an approval cannot decide it', 403, 'SELF_APPROVAL_FORBIDDEN');
    }
    if (input.decision !== 'grant' && input.decision !== 'deny') throw new ControlError('decision must be "grant" or "deny"', 400, 'INVALID_DECISION');
    if (typeof input.reason !== 'string' || input.reason.trim().length < 3 || input.reason.length > 1000) {
      throw new ControlError('reason must be 3 to 1000 characters', 400, 'INVALID_REASON');
    }
    const next = this.copy(record);
    next.status = input.decision === 'grant' ? 'granted' : 'denied';
    next.decidedBy = partyOf(input.approver);
    next.decidedAt = this.now().toISOString();
    next.reason = input.reason.trim();
    return next;
  }

  /**
   * Applies a decision produced by `prepareDecision`. Refuses when the record
   * moved in between (it can only have moved if the caller awaited between
   * the two calls), so a stale prepared decision can never overwrite a newer one.
   */
  commitDecision(next: ApprovalRecord): ApprovalRecord {
    const record = this.records.get(next.id);
    if (!record) throw new ControlError(`unknown approval ${next.id}`, 404, 'UNKNOWN_APPROVAL');
    if (record.status !== 'pending' || (next.status !== 'granted' && next.status !== 'denied') || !next.decidedBy || !next.decidedAt) {
      throw new ControlError(`approval ${next.id} is ${record.status}; the prepared decision is stale`, 409, 'APPROVAL_ALREADY_DECIDED');
    }
    record.status = next.status;
    record.decidedBy = { ...next.decidedBy };
    record.decidedAt = next.decidedAt;
    if (next.reason !== undefined) record.reason = next.reason;
    this.onChange();
    return this.copy(record);
  }

  decide(id: string, input: { approver: RunInitiator; decision: 'grant' | 'deny'; reason: string }): ApprovalRecord {
    return this.commitDecision(this.prepareDecision(id, input));
  }

  /**
   * Decides whether one candidate tool of one step of one run is covered,
   * without changing anything. A granted approval that this run would be the
   * first to use comes back with `pendingConsumption`: the caller must commit
   * it with `consume()` (after its audit entry is durable) before running.
   *
   * Covered only when every one of these holds:
   *  - the approval is for this plan (never another plan, even with identical inputs);
   *  - it is granted, or consumed by this same run (single use per run);
   *  - it was decided no later than the run started (a run that began before
   *    the human decided cannot pick the approval up mid-flight);
   *  - this run was started by the principal who requested it;
   *  - the inputs about to execute hash to the digest the human approved;
   *  - it binds this tool at this step, at this artifact digest and risk tier.
   */
  evaluate(input: ApprovalCheck): ApprovalEvaluation {
    if (!input.initiator) {
      return { granted: false, detail: 'no Core principal started this run; an approval can only cover a run started by its requester' };
    }
    if (typeof input.inputsDigest !== 'string' || !DIGEST.test(input.inputsDigest)) {
      return { granted: false, detail: 'the run did not present a digest of the inputs it will execute' };
    }
    const reasons: string[] = [];
    for (const record of this.records.values()) {
      if (record.planId !== input.planId) continue;
      this.expire(record);
      const binding = record.bindings.find((b) => b.stepIndex === input.stepIndex && b.toolId === input.toolId);
      const label = record.id;
      if (record.status === 'consumed' && record.consumedByRun !== input.runId) {
        reasons.push(`${label} was consumed by ${record.consumedByRun}`);
        continue;
      }
      if (record.status !== 'granted' && record.status !== 'consumed') {
        reasons.push(`${label} is ${record.status}`);
        continue;
      }
      if (!record.decidedAt || Date.parse(record.decidedAt) > Date.parse(input.runStartedAt)) {
        reasons.push(`${label} was decided after run ${input.runId} started`);
        continue;
      }
      if (record.requestedBy.principalId !== input.initiator.principalId) {
        reasons.push(`${label} was requested by another principal`);
        continue;
      }
      if (record.inputsDigest !== input.inputsDigest) {
        reasons.push(`${label} was granted for inputs ${record.inputsDigest}, the run would execute ${input.inputsDigest}`);
        continue;
      }
      if (!binding) {
        reasons.push(`${label} does not cover ${input.toolId} at step ${input.stepIndex}`);
        continue;
      }
      if (binding.artifactDigest !== input.artifactDigest) {
        reasons.push(`${label} was granted for digest ${binding.artifactDigest}, not ${input.artifactDigest}`);
        continue;
      }
      if (binding.risk !== input.risk) {
        reasons.push(`${label} was granted for risk ${binding.risk}, the tool is now ${input.risk}`);
        continue;
      }
      if (record.status === 'granted') {
        return { granted: true, detail: `approved by ${label}`, approvalId: record.id, consumed: true, pendingConsumption: { approvalId: record.id, runId: input.runId } };
      }
      return { granted: true, detail: `approved by ${label}`, approvalId: record.id, consumed: false };
    }
    return { granted: false, detail: reasons.length ? `no usable approval: ${reasons.join('; ')}` : 'no approval was requested for this plan' };
  }

  /** Marks a granted approval consumed by `runId`. Refuses unless it is still granted and unexpired. */
  consume(approvalId: string, runId: string): ApprovalRecord {
    const record = this.records.get(approvalId);
    if (!record) throw new ControlError(`unknown approval ${approvalId}`, 404, 'UNKNOWN_APPROVAL');
    this.expire(record);
    if (record.status !== 'granted') throw new ControlError(`approval ${approvalId} is ${record.status}; it cannot be consumed`, 409, 'APPROVAL_NOT_GRANTED');
    record.status = 'consumed';
    record.consumedByRun = runId;
    record.consumedAt = this.now().toISOString();
    this.onChange();
    return this.copy(record);
  }

  /** `evaluate` and, when needed, `consume` in one step (no audit hook: library use and tests). */
  check(input: ApprovalCheck): ApprovalVerdict {
    const verdict = this.evaluate(input);
    if (verdict.pendingConsumption) this.consume(verdict.pendingConsumption.approvalId, verdict.pendingConsumption.runId);
    const { pendingConsumption: _ignored, ...rest } = verdict;
    return rest;
  }

  snapshot(): ApprovalRecord[] {
    return [...this.records.values()].map((record) => this.copy(record));
  }
}
