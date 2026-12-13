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
import type { AuditActor } from './audit.js';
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

  /** Engaging an engaged switch keeps the original reason and does not bump the generation. */
  engage(by: AuditActor, reason: string): { state: KillSwitchState; changed: boolean } {
    if (this.current.engaged) return { state: this.state(), changed: false };
    this.current = { engaged: true, generation: this.current.generation + 1, changedAt: this.now().toISOString(), by: { ...by }, reason };
    this.onChange();
    return { state: this.state(), changed: true };
  }

  release(by: AuditActor, reason: string): { state: KillSwitchState; changed: boolean } {
    if (!this.current.engaged) return { state: this.state(), changed: false };
    this.current = { engaged: false, generation: this.current.generation + 1, changedAt: this.now().toISOString(), by: { ...by }, reason };
    this.onChange();
    return { state: this.state(), changed: true };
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

export function inputsDigestOf(inputs: unknown[]): string {
  return `sha256:${createHash('sha256').update(JSON.stringify(inputs ?? [])).digest('hex')}`;
}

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
  initiator?: RunInitiator;
}

export interface ApprovalVerdict {
  granted: boolean;
  detail: string;
  approvalId?: string;
  /** True when this check consumed a granted approval (first use by this run). */
  consumed?: boolean;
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
    if (input.bindings.length === 0) throw new ControlError(`plan ${input.planId} runs no tool that requires approval`, 409, 'APPROVAL_NOT_REQUIRED');
    const ttl = input.ttlMs ?? DEFAULT_APPROVAL_TTL_MS;
    if (!Number.isInteger(ttl) || ttl < 60_000 || ttl > MAX_APPROVAL_TTL_MS) {
      throw new ControlError(`ttlMs must be an integer between 60000 and ${MAX_APPROVAL_TTL_MS}`, 400, 'INVALID_APPROVAL_TTL');
    }
    const at = this.now();
    const record: ApprovalRecord = {
      id: `approval-${randomUUID()}`,
      planId: input.planId,
      inputsDigest: input.inputsDigest,
      bindings: input.bindings.map((b) => ({ ...b })),
      status: 'pending',
      requestedBy: partyOf(input.requester),
      requestedAt: at.toISOString(),
      expiresAt: new Date(at.getTime() + ttl).toISOString(),
    };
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

  decide(id: string, input: { approver: RunInitiator; decision: 'grant' | 'deny'; reason: string }): ApprovalRecord {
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
    record.status = input.decision === 'grant' ? 'granted' : 'denied';
    record.decidedBy = partyOf(input.approver);
    record.decidedAt = this.now().toISOString();
    record.reason = input.reason.trim();
    this.onChange();
    return this.copy(record);
  }

  /**
   * Decides whether one candidate tool of one step of one run is covered.
   * Consumes a granted approval on first use; afterwards only the consuming
   * run is covered.
   */
  check(input: ApprovalCheck): ApprovalVerdict {
    if (!input.initiator) {
      return { granted: false, detail: 'no Core principal started this run; an approval can only cover a run started by its requester' };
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
      if (record.requestedBy.principalId !== input.initiator.principalId) {
        reasons.push(`${label} was requested by another principal`);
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
      let consumed = false;
      if (record.status === 'granted') {
        record.status = 'consumed';
        record.consumedByRun = input.runId;
        record.consumedAt = this.now().toISOString();
        consumed = true;
        this.onChange();
      }
      return { granted: true, detail: `approved by ${label}`, approvalId: record.id, consumed };
    }
    return { granted: false, detail: reasons.length ? `no usable approval: ${reasons.join('; ')}` : 'no approval was requested for this plan' };
  }

  snapshot(): ApprovalRecord[] {
    return [...this.records.values()].map((record) => this.copy(record));
  }
}
