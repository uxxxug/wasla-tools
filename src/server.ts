/**
 * Tool Plane HTTP surface.
 *
 * Read/plan endpoints plus the two writes a deployment needs: report an
 * operator decision and register a manifest. Execution itself is refused
 * unless a runner endpoint is configured — the control plane does not execute
 * tools, and it does not pretend to.
 *
 * Security posture (the surface used to be open to anyone who could reach the
 * port):
 *  - every `/v1` route requires the bearer token, compared in constant time;
 *  - request bodies are capped (default 256 KiB) and must be JSON;
 *  - each client is rate-limited per minute;
 *  - machine evidence (scan/install/healthcheck/execution) cannot be posted
 *    over HTTP at all: it is produced by the ingestion pipeline, so a caller
 *    cannot hand itself a `verified` install record;
 *  - starting a run also needs the caller's own Core session
 *    (`x-wasla-core-session`), verified by Core (`identity.ts`) whenever a
 *    Core verifier is configured — mandatory in production. The principal and
 *    the request's `x-correlation-id` are bound into the run record and every
 *    execution evidence record;
 *  - Core decides whether that principal may run tools (`tools.execute`) or
 *    approve them (`tools.approve`) through `POST /v1/tools/access/check`
 *    (Core ADR 0033); mandatory in production, fail closed;
 *  - human approvals, the kill switch and run cancellation (`control.ts`) are
 *    control-plane routes, and every decision on them — granted or refused —
 *    is appended to the hash-chained audit log (`audit.ts`).
 *
 * Control routes:
 *
 * | Route | Who | Effect |
 * | --- | --- | --- |
 * | `GET /v1/capabilities` | admin token | per-tier executability, approvals, kill switch, Core and runner status |
 * | `POST /v1/plans/:id/runs[?wait=false]` | + Core `tools.execute` | starts a run (202 with `wait=false`) |
 * | `POST /v1/runs/:id/cancel` | + run initiator with `tools.execute`, or `tools.approve` | aborts a running run |
 * | `POST /v1/approvals` | + Core `tools.execute` | requests approval for a plan's gated tools |
 * | `POST /v1/approvals/:id/decision` | + Core `tools.approve`, not the requester | grants or denies |
 * | `GET /v1/approvals[/:id]` | admin token | reads approvals |
 * | `GET /v1/kill-switch`, `POST /v1/kill-switch` | engage: admin token; release: + Core `tools.approve` | latch for the plane and its runners |
 * | `GET /v1/audit-log` | admin token | audit entries and the chain head to anchor |
 */

import { createHash, randomUUID, timingSafeEqual } from 'node:crypto';
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import type { TaskSpec, ToolManifest } from './contracts.js';
import { EvidenceLedger, type EvidenceKind } from './evidence.js';
import { EvidenceReplicator, evidenceStoreFromEnv, type DualEvidenceStore, type ReplicatorFinding } from './evidence-store/index.js';
import { ToolRegistry } from './registry.js';
import { Orchestrator, type Executor, type RunnerCapabilities } from './orchestrator.js';
import { isolationProfile } from './policy.js';
import { planInstall, supportedKinds } from './adapters/index.js';
import { manifestProblems } from './validate.js';
import { SnapshotStore, StoreError, type PlaneSnapshot } from './store.js';
import { runnerClient, runnerUrlTransportGap } from './runner/client.js';
import { correlationIdOf } from './runner/http.js';
import { AuditError, AuditLog, type AuditAction, type AuditActor, type AuditEntry, type AuditFs, type AuditInput } from './audit.js';
import { ApprovalStore, ControlError, KillSwitch, inputsDigestOf, isKillSwitchState, DEFAULT_APPROVAL_TTL_MS, MAX_APPROVAL_TTL_MS, type ApprovalStatus } from './control.js';
import type { RiskClass, RunRecord } from './contracts.js';
import {
  IdentityUnavailable,
  authorizationGap,
  coreIdentityVerifier,
  coreToolAccessChecker,
  initiatorOf,
  sessionCredentialOf,
  type CoreIdentityVerifier,
  type CoreRole,
  type RunAuthorization,
  type RunInitiator,
  type ToolAccessChecker,
  type ToolPermission,
} from './identity.js';
import { postureFromEnv, productionSignalled } from './posture.js';

/** Header carrying the caller's own Core session credential (`Bearer <token>` or bare). */
export const CORE_SESSION_HEADER = 'x-wasla-core-session';

export interface ServerOptions {
  /** e.g. `http://127.0.0.1:9100` — a runner that accepts one tool invocation. */
  runnerUrl?: string;
  /** Bearer token the runner expects. Never logged. */
  runnerToken?: string;
  /**
   * Bearer token required on every `/v1` route. Mandatory: a control plane
   * that can register tools and move them to `available` without a credential
   * is an unauthenticated write surface.
   */
  adminToken: string;
  /** Directory holding `state.json`; when set, state survives a restart. */
  stateDir?: string;
  /** Humans allowed to justify `operator` transitions. */
  operators?: string[];
  /**
   * Separate credential for the ingestion pipeline (scanner, installer,
   * health checker). Without it, machine evidence cannot be posted over HTTP
   * at all, which is the stricter default.
   */
  evidenceToken?: string;
  /**
   * Issuer names the pipeline may attest. Evidence whose `issuer` is not in
   * this list is refused even with the evidence token: a caller cannot invent
   * a scanner identity.
   */
  evidenceIssuers?: string[];
  /** Evidence kinds a caller may post. Machine evidence is not in this list. */
  acceptedEvidenceKinds?: EvidenceKind[];
  maxBodyBytes?: number;
  requestsPerMinute?: number;
  now?: () => Date;
  /**
   * Production posture: a run is verified only when the runner attests
   * enforcement that meets the tool's risk tier (cgroups mandatory for every
   * tier). Defaults to `productionSignalled(process.env)` (`src/posture.ts`); the
   * entry point always passes it from `postureFromEnv`.
   */
  production?: boolean;
  /**
   * Verifies the caller's Core session (`identity.ts`). Mandatory in
   * production: the plane refuses to start without it rather than record runs
   * with no accountable principal.
   */
  coreIdentity?: CoreIdentityVerifier;
  /** Additional Core session permission / roles a principal needs to start a run (checked before `toolAccess`). */
  runAuthorization?: RunAuthorization;
  /**
   * Core tool-permission check (`POST /v1/tools/access/check`, Core ADR 0033).
   * When set, starting a run or requesting an approval needs `tools.execute`
   * and deciding an approval or releasing the kill switch needs
   * `tools.approve`, as Core answers them. Mandatory in production.
   */
  toolAccess?: ToolAccessChecker;
  /** Organization the tool permissions are checked in (Core `organization_id`). Unset: platform scope. */
  organizationId?: string;
  /** Additional session permission / roles an approver needs (checked before `toolAccess`). */
  approveAuthorization?: RunAuthorization;
  /** Default approval lifetime. Default 15 minutes; bounded by 24 hours. */
  approvalTtlMs?: number;
  /** Tests and embedding: executor to use instead of the HTTP runner client. */
  executor?: Executor;
  /**
   * Fault injection (tests only): replace the audit log's file-system calls
   * and fail the state snapshot write, to prove what survives a full disk,
   * a failed fsync or a crash between the audit entry and the state.
   */
  faults?: { auditFs?: Partial<AuditFs>; beforeSnapshotSave?: () => void };
  /**
   * Off-host evidence storage (`docs/EVIDENCE_STORAGE.md`): every committed
   * evidence record and every audit entry is replicated in the background to
   * each destination, and re-read on a schedule. Mandatory in production
   * unless `evidenceStoreOptOut` says, explicitly, that it is not used.
   */
  evidenceStore?: DualEvidenceStore;
  /** Production without an evidence store (an owner decision); reported by capabilities. */
  evidenceStoreOptOut?: boolean;
  /** Replicator schedule. Default 30 s; `auditEvery` default 10 ticks; `autoStart` default true. */
  evidenceReplication?: { intervalMs?: number; auditEvery?: number; autoStart?: boolean };
}

/** Audited actions whose `accepted` entry describes a change to the durable state (`state.json`). */
const STATE_CHANGING: ReadonlySet<AuditAction> = new Set<AuditAction>([
  'tool.registered',
  'tool.transition',
  'evidence.posted',
  'approval.requested',
  'approval.granted',
  'approval.denied',
  'approval.consumed',
  'kill-switch.engaged',
  'kill-switch.released',
]);

class HttpError extends Error {
  constructor(
    message: string,
    readonly status: number,
    readonly code: string,
    readonly headers: Record<string, string> = {},
  ) {
    super(message);
    this.name = 'HttpError';
  }
}

function json(res: ServerResponse, status: number, body: unknown): void {
  const payload = JSON.stringify(body);
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'content-length': Buffer.byteLength(payload),
    'cache-control': 'no-store',
    'x-content-type-options': 'nosniff',
  });
  res.end(payload);
}

function sameToken(given: string | undefined, expected: string): boolean {
  if (!given) return false;
  const a = createHash('sha256').update(given).digest();
  const b = createHash('sha256').update(expected).digest();
  return timingSafeEqual(a, b);
}

async function readBody(req: IncomingMessage, limit: number): Promise<unknown> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of req) {
    size += (chunk as Buffer).length;
    if (size > limit) throw new HttpError('request body too large', 413, 'PAYLOAD_TOO_LARGE');
    chunks.push(chunk as Buffer);
  }
  const raw = Buffer.concat(chunks).toString('utf8');
  if (!raw) return {};
  try {
    return JSON.parse(raw);
  } catch {
    throw new HttpError('body is not valid JSON', 400, 'INVALID_JSON');
  }
}

/** Executor that forwards to an isolated runner and requires a digest back. */
function remoteExecutor(options: ServerOptions): Executor {
  return runnerClient({
    url: options.runnerUrl ?? '',
    token: options.runnerToken,
    unconfigured: 'no runner configured: the control plane cannot execute a tool by itself',
  });
}

const PRODUCTION_BOUNDARY: Record<RiskClass, ReadonlyArray<'namespace-sandbox' | 'vm'>> = {
  low: ['namespace-sandbox', 'vm'],
  medium: ['namespace-sandbox', 'vm'],
  high: ['namespace-sandbox', 'vm'],
  critical: ['vm'],
};

/** Why a production plane must not dispatch a tool of `risk` to a runner reporting `caps`; null when it may. */
export function productionDispatchGap(caps: RunnerCapabilities, risk: RiskClass): string | null {
  if (caps.production !== true) return `runner ${caps.runner} is not in production posture`;
  if (caps.killSwitch?.engaged) return `runner ${caps.runner} kill switch is engaged`;
  const tier = caps.tiers[risk];
  if (!tier || !tier.runs) return `runner ${caps.runner} refuses ${risk}${tier?.reason ? `: ${tier.reason}` : ''}`;
  if (!tier.boundary || !PRODUCTION_BOUNDARY[risk].includes(tier.boundary as 'namespace-sandbox' | 'vm')) {
    return `${risk} requires ${PRODUCTION_BOUNDARY[risk].join(' or ')}; runner ${caps.runner} offers ${tier.boundary ?? 'nothing'}`;
  }
  return null;
}

/**
 * Production: ask the runner what it enforces BEFORE dispatching. The
 * attested enforcement is still checked after the run (orchestrator), but a
 * tool that ran on a host without the required boundary has already had its
 * effects; this refuses the dispatch instead. Unknown capabilities refuse.
 */
function preflightExecutor(inner: Executor): Executor {
  const refused = (detail: string) => ({ ok: false, detail: `refused before dispatch: ${detail}`, measuredDigest: '', durationMs: 0 });
  return {
    async execute(input) {
      let caps: RunnerCapabilities;
      try {
        caps = await inner.capabilities!();
      } catch (error) {
        return refused(`runner capabilities unavailable (${(error as Error).message})`);
      }
      const gap = productionDispatchGap(caps, input.isolation.risk);
      if (gap) return refused(gap);
      return inner.execute(input);
    },
    ...(inner.cancel ? { cancel: inner.cancel.bind(inner) } : {}),
    ...(inner.killSwitch ? { killSwitch: inner.killSwitch.bind(inner) } : {}),
    capabilities: inner.capabilities!.bind(inner),
  };
}

interface RateWindow {
  startedAt: number;
  count: number;
}

export function createToolPlane(options: ServerOptions) {
  if (!options.adminToken || options.adminToken.length < 16) {
    throw new Error('adminToken must be set and at least 16 characters');
  }
  const maxBody = options.maxBodyBytes ?? 256 * 1024;
  const perMinute = options.requestsPerMinute ?? 120;
  const acceptedKinds = options.acceptedEvidenceKinds ?? ['operator', 'refusal'];
  const machineKinds: EvidenceKind[] = ['source-identified', 'scan', 'install', 'healthcheck', 'execution'];
  const evidenceIssuers = new Set(options.evidenceIssuers ?? []);
  if (options.evidenceToken && options.evidenceToken.length < 16) {
    throw new Error('evidenceToken must be at least 16 characters');
  }
  if (options.evidenceToken && options.evidenceToken === options.adminToken) {
    throw new Error('evidenceToken must differ from adminToken');
  }
  const nowIso = () => (options.now ?? (() => new Date()))().toISOString();

  const store = options.stateDir ? new SnapshotStore(`${options.stateDir}/state.json`, options.faults?.beforeSnapshotSave) : null;
  const snapshot = store?.load() ?? null;

  let persist: () => void = () => {};
  const onChange = (): void => persist();

  const now = options.now ?? (() => new Date());
  const ledger = new EvidenceLedger({ records: snapshot?.evidence ?? [], onChange });
  const registry = new ToolRegistry(ledger, { operators: options.operators ?? [], onChange });
  if (snapshot) registry.restore(snapshot.records);
  const persistedKill = snapshot?.control?.killSwitch;
  if (persistedKill !== undefined && !isKillSwitchState(persistedKill)) throw new Error('persisted kill switch state is malformed; refusing to start');
  const killSwitch = new KillSwitch(persistedKill, onChange, now);
  const approvals = new ApprovalStore(snapshot?.control?.approvals ?? [], onChange, now);
  // Opened after the snapshot so a damaged audit log stops the start (AuditError).
  const audit = new AuditLog({ ...(options.stateDir ? { file: `${options.stateDir}/audit.log` } : {}), now, ...(options.faults?.auditFs ? { fs: options.faults.auditFs } : {}) });

  // ------------------------------------------------------------ durability
  //
  // Write-ahead audit. Every change to durable state follows one order:
  //   1. validate (prepare*/check*: throws, changes nothing);
  //   2. append the `accepted` audit entry and fsync it — if that fails the
  //      request is answered 503 and nothing changed;
  //   3. apply the change in memory and write state.json, which records the
  //      audit position it includes (`audit.seq`).
  // So no change exists without a durable audit entry. The converse — an
  // entry whose change never became durable (crash or failed state write
  // between 2 and 3) — is detected on start: entries after the snapshot's
  // `audit.seq` are recorded as not applied (`audit.recovered`), except an
  // engaged kill switch, which is re-applied (stopping is the safe side).
  // A failed state write at runtime leaves the plane *degraded*: every
  // mutation, run and approval use is refused until a restart recovers.
  //
  // Things that already happened and cannot be refused (a run that ended, a
  // kill switch engaged, a run cancelled) are never lost when their entry
  // cannot be written: the entry goes to an outbox kept in state.json and
  // flushed in order before the next entry, and the plane is degraded.

  const pendingAudit: AuditInput[] = [];
  for (const entry of snapshot?.pendingAudit ?? []) pendingAudit.push(entry as unknown as AuditInput);
  let degraded: { reason: string; at: string } | null = null;

  const nowStamp = (): string => now().toISOString();

  persist = () => {
    if (!store) return;
    const state: Omit<PlaneSnapshot, 'version' | 'savedAt'> = {
      evidence: ledger.snapshot(),
      records: registry.list(),
      control: { killSwitch: killSwitch.state(), approvals: approvals.snapshot() },
      audit: { seq: audit.length, head: audit.head() },
      ...(pendingAudit.length ? { pendingAudit: pendingAudit.map((entry) => JSON.parse(JSON.stringify(entry)) as Record<string, unknown>) } : {}),
    };
    store.save(state);
  };

  function degrade(reason: string): void {
    if (!degraded) degraded = { reason, at: nowStamp() };
    process.stderr.write(`${JSON.stringify({ msg: 'tool-plane degraded: mutations, runs and approvals refused until restart', reason })}\n`);
  }

  /** Appends the outbox, oldest first. Each queued entry carries an outboxId so a replay after a crash never duplicates it. */
  function flushPending(): void {
    if (pendingAudit.length === 0) return;
    while (pendingAudit.length > 0) {
      audit.append(pendingAudit[0]!);
      pendingAudit.shift();
    }
    try {
      persist();
    } catch (error) {
      degrade(`state write failed after flushing the audit outbox: ${(error as Error).message}`);
    }
  }

  const record = (input: AuditInput): AuditEntry => {
    flushPending();
    return audit.append(input);
  };

  /**
   * For facts that already happened: record now, or keep in the outbox and
   * degrade. Never silent — the caller gets `{ recorded: false }` to report.
   */
  function recordOrQueue(input: AuditInput): { recorded: true; seq: number } | { recorded: false; error: string } {
    try {
      return { recorded: true, seq: record(input).seq };
    } catch (error) {
      const message = (error as Error).message;
      pendingAudit.push({ ...input, detail: { ...(input.detail ?? {}), outboxId: randomUUID(), queuedAt: nowStamp(), auditError: message } });
      degrade(`audit entry ${input.action} for ${input.subject} could not be written (${message}); kept in the outbox`);
      try {
        persist();
      } catch {
        // the outbox stays in memory; degraded already says why
      }
      return { recorded: false, error: message };
    }
  }

  function assertWritable(): void {
    const reason = degraded?.reason ?? (audit.failure ? `audit log: ${audit.failure}` : null);
    if (reason) throw new HttpError(`tool plane is degraded (${reason}); restart it to recover — no change is accepted meanwhile`, 503, 'PLANE_DEGRADED');
  }

  /**
   * Write-ahead commit of one state change: the audit entry first, then the
   * change. `apply` must not throw for a validated change; if it does, the
   * log records that the entry's change was not applied.
   */
  function commit<T>(entry: AuditInput, apply: () => T): T {
    assertWritable();
    const written = record(entry);
    try {
      return apply();
    } catch (error) {
      if (error instanceof StoreError) {
        degrade(`state write failed after audit entry ${written.seq} (${error.message})`);
        throw new HttpError(`the change was audited (entry ${written.seq}) but could not be made durable; the plane is degraded and will reconcile on restart`, 503, 'STATE_NOT_DURABLE');
      }
      recordOrQueue({ action: 'audit.recovered', outcome: 'failed', actor: { kind: 'system' }, subject: entry.subject, detail: { kind: 'not-applied', seq: written.seq, action: entry.action, error: (error as Error).message } });
      throw error;
    }
  }

  /**
   * Every entry with `seq > after` — the whole tail, not `AuditLog.list`'s
   * first 1000. Recovery must see it all: an engage audited 1001 entries after
   * the state mark must still be re-applied (stopping is the safe side).
   * The result is checked to be contiguous (`after + 1` … `audit.length`):
   * no gap, no overlap; a mismatch stops start-up instead of recovering from
   * a partial view.
   */
  function entriesAfter(after: number): AuditEntry[] {
    const tail = audit.since(after);
    const first = Math.max(after, 0) + 1;
    for (const [i, entry] of tail.entries()) {
      if (entry.seq !== first + i) throw new Error(`audit recovery: entry ${first + i} expected, found seq ${entry.seq}`);
    }
    if (first + tail.length - 1 !== Math.max(audit.length, after)) throw new Error(`audit recovery: tail ends at ${first + tail.length - 1}, log length ${audit.length}`);
    return tail;
  }

  // ------------------------------------------------------------- recovery
  {
    const mark = snapshot?.audit;
    if (mark) {
      if (!Number.isInteger(mark.seq) || mark.seq < 0 || mark.seq > audit.length) {
        throw new AuditError(`state.json includes audit entries up to ${mark.seq} but the log has ${audit.length}; refusing to start on a truncated or replaced audit log`, 'AUDIT_CHAIN_BROKEN');
      }
      if (mark.seq > 0 && audit.at(mark.seq)?.hash !== mark.head) {
        throw new AuditError(`audit entry ${mark.seq} is not the one state.json was written after; refusing to start on a replaced audit log`, 'AUDIT_CHAIN_BROKEN');
      }
    }
    // No mark: a snapshot from before marks existed (nothing to compare), or no snapshot at all (nothing was ever durable).
    const from = mark ? mark.seq : snapshot ? audit.length : 0;
    const notApplied = entriesAfter(from).filter((entry) => entry.outcome === 'accepted' && STATE_CHANGING.has(entry.action));
    let recovered = false;
    if (audit.recovery.tornTail) {
      record({ action: 'audit.recovered', outcome: 'completed', actor: { kind: 'system' }, subject: 'audit-log', detail: { kind: 'torn-tail', ...audit.recovery.tornTail } });
      recovered = true;
    }
    // Outbox entries already in the log (appended, then a crash before state.json dropped them) are not appended twice.
    const seenOutbox = new Set(entriesAfter(0).map((entry) => (entry.detail as { outboxId?: unknown } | undefined)?.outboxId).filter(Boolean));
    for (let i = pendingAudit.length - 1; i >= 0; i -= 1) {
      if (seenOutbox.has((pendingAudit[i]!.detail as { outboxId?: unknown } | undefined)?.outboxId)) pendingAudit.splice(i, 1);
    }
    if (pendingAudit.length) {
      flushPending();
      recovered = true;
    }
    if (notApplied.length) {
      record({
        action: 'audit.recovered',
        outcome: 'completed',
        actor: { kind: 'system' },
        subject: 'state',
        detail: {
          kind: 'not-applied',
          reason: 'these audited changes are not in state.json (crash or failed state write between the audit entry and the state)',
          entries: notApplied.map((entry) => ({ seq: entry.seq, action: entry.action, subject: entry.subject })),
        },
      });
      const lastKill = [...notApplied].reverse().find((entry) => entry.action === 'kill-switch.engaged' || entry.action === 'kill-switch.released');
      if (lastKill?.action === 'kill-switch.engaged' && !killSwitch.engaged) {
        const reason = `recovered: engage audited at entry ${lastKill.seq} was not in state.json`;
        const next = killSwitch.prepare(true, { kind: 'system' }, reason);
        record({ action: 'kill-switch.engaged', outcome: 'accepted', actor: { kind: 'system' }, subject: 'kill-switch', detail: { reason, changed: true, generation: next.state.generation, recoveredFrom: lastKill.seq } });
        killSwitch.commit(next.state);
      }
      recovered = true;
    }
    if (recovered || (store && !mark && snapshot)) persist();
  }

  const production = options.production ?? productionSignalled(process.env);
  if (production && !options.coreIdentity) {
    throw new Error('production requires a Core identity verifier (CORE_URL): runs must be bound to a Core principal');
  }
  if (production && !options.toolAccess) {
    throw new Error('production requires the Core tool-permission check (POST /v1/tools/access/check): tools.execute must be decided by Core');
  }
  if (production && !options.stateDir) {
    throw new Error('production requires STATE_DIR: the audit log, evidence ledger and kill switch must survive a restart (in-memory state restarts released)');
  }
  if (production && !options.evidenceStore && !options.evidenceStoreOptOut) {
    throw new Error('production requires the evidence store (WASLA_EVIDENCE_*), or an explicit opt-out (WASLA_EVIDENCE_STORE=off): evidence must not live on this host only');
  }
  if (options.evidenceStore && options.evidenceStoreOptOut) throw new Error('evidenceStore and evidenceStoreOptOut are mutually exclusive');
  const replicator = options.evidenceStore
    ? new EvidenceReplicator({
        store: options.evidenceStore,
        ledger,
        audit,
        report: (finding: ReplicatorFinding) => {
          recordOrQueue({ action: 'evidence-store.finding', outcome: 'failed', actor: { kind: 'system' }, subject: finding.digest ?? finding.destination ?? 'evidence-store', detail: { ...finding } });
          process.stderr.write(`${JSON.stringify({ msg: 'evidence-store finding', ...finding })}\n`);
        },
        ...(options.evidenceReplication?.intervalMs ? { intervalMs: options.evidenceReplication.intervalMs } : {}),
        ...(options.evidenceReplication?.auditEvery ? { auditEvery: options.evidenceReplication.auditEvery } : {}),
        ...(options.now ? { now: options.now } : {}),
      })
    : null;
  const runAuthorization = options.runAuthorization ?? {};
  const approveAuthorization = options.approveAuthorization ?? {};
  const approvalTtl = options.approvalTtlMs ?? DEFAULT_APPROVAL_TTL_MS;
  if (!Number.isInteger(approvalTtl) || approvalTtl < 60_000 || approvalTtl > MAX_APPROVAL_TTL_MS) {
    throw new Error(`approvalTtlMs must be between 60000 and ${MAX_APPROVAL_TTL_MS}`);
  }
  /** Approvers can be told apart from everyone else only by Core: a tool-permission check or explicit approver rules. */
  const approverRuleConfigured = Boolean(options.toolAccess) || Boolean(approveAuthorization.requiredPermission) || Boolean(approveAuthorization.allowedRoles?.length);
  const approvalsEnabled = Boolean(options.coreIdentity) && approverRuleConfigured;
  if (production && !options.executor && options.runnerUrl) {
    const gap = runnerUrlTransportGap(options.runnerUrl);
    if (gap) throw new Error(`production: RUNNER_URL ${gap}`);
  }
  const baseExecutor = options.executor ?? remoteExecutor(options);
  if (production && !baseExecutor.capabilities) {
    throw new Error('production requires an executor that reports its capabilities: nothing is dispatched to a runner whose isolation is unknown');
  }
  const executor = production ? preflightExecutor(baseExecutor) : baseExecutor;

  const orchestrator = new Orchestrator({
    registry,
    ledger,
    executor,
    now,
    halted: () => (killSwitch.engaged ? (killSwitch.state().reason ?? 'engaged') : null),
    approvals: (ctx) => {
      if (degraded || audit.failure) return { granted: false, detail: `tool plane is degraded (${degraded?.reason ?? audit.failure}); no approval is used` };
      const verdict = approvals.evaluate({
        planId: ctx.plan.id,
        runId: ctx.runId,
        stepIndex: ctx.step.index,
        toolId: ctx.tool.manifest.id,
        artifactDigest: ctx.tool.manifest.source.digest,
        risk: ctx.isolation.risk,
        inputsDigest: ctx.inputsDigest,
        runStartedAt: ctx.runStartedAt,
        ...(ctx.initiator ? { initiator: ctx.initiator } : {}),
      });
      if (verdict.pendingConsumption) {
        // Write-ahead: the consumption is durable in the log before the approval is marked used and before the tool runs.
        const { approvalId, runId } = verdict.pendingConsumption;
        try {
          commit(
            { action: 'approval.consumed', outcome: 'accepted', actor: { kind: 'system' }, subject: approvalId, detail: { runId, toolId: ctx.tool.manifest.id, step: ctx.step.index, inputsDigest: ctx.inputsDigest } },
            () => approvals.consume(approvalId, runId),
          );
        } catch (error) {
          return { granted: false, detail: `approval ${approvalId} not used: ${(error as Error).message}` };
        }
      }
      return { granted: verdict.granted, detail: verdict.detail, ...(verdict.approvalId ? { approvalId: verdict.approvalId } : {}) };
    },
    ...(production ? { requireEnforcement: { production: true } } : {}),
  });

  /** Tells the runner about the latch. A failure is audited and reported, never hidden. */
  async function signalRunner(engaged: boolean, reason: string): Promise<{ ok: boolean; error?: string }> {
    if (!executor.killSwitch) return { ok: false, error: 'executor has no kill switch' };
    try {
      await executor.killSwitch(engaged, reason);
      return { ok: true };
    } catch (error) {
      const message = (error as Error).message;
      recordOrQueue({ action: 'runner.signal-failed', outcome: 'failed', actor: { kind: 'system' }, subject: 'kill-switch', detail: { engaged, error: message } });
      return { ok: false, error: message };
    }
  }
  // A persisted engaged latch is re-sent at start: a restarted runner is unlatched until told.
  const initialRunnerSignal = killSwitch.engaged && (options.runnerUrl || options.executor) ? signalRunner(true, killSwitch.state().reason ?? 'engaged') : Promise.resolve({ ok: true });

  const windows = new Map<string, RateWindow>();
  function rateLimited(client: string): boolean {
    const now = Date.now();
    const window = windows.get(client);
    if (!window || now - window.startedAt >= 60_000) {
      windows.set(client, { startedAt: now, count: 1 });
      return false;
    }
    window.count += 1;
    return window.count > perMinute;
  }

  function tokenOf(req: IncomingMessage): string | undefined {
    const auth = req.headers.authorization;
    return auth?.startsWith('Bearer ') ? auth.slice(7) : undefined;
  }

  function roleOf(req: IncomingMessage): 'admin' | 'evidence' | null {
    const given = tokenOf(req);
    if (sameToken(given, options.adminToken)) return 'admin';
    if (options.evidenceToken && sameToken(given, options.evidenceToken)) return 'evidence';
    return null;
  }


  function actorOf(role: 'admin' | 'evidence', initiator?: RunInitiator): AuditActor {
    if (initiator) {
      return { kind: 'core-principal', principalId: initiator.principalId, sessionId: initiator.sessionId, serviceName: initiator.serviceName, roles: [...initiator.roles] };
    }
    return { kind: role === 'admin' ? 'admin-token' : 'evidence-token' };
  }

  function correlationOf(req: IncomingMessage, res: ServerResponse): string {
    const raw = req.headers['x-correlation-id'];
    const correlationId = raw === undefined ? randomUUID() : correlationIdOf(raw);
    if (!correlationId) {
      throw new HttpError('x-correlation-id must match ^[A-Za-z0-9._:-]{1,128}$ and be sent once', 400, 'INVALID_CORRELATION_ID');
    }
    res.setHeader('x-correlation-id', correlationId);
    return correlationId;
  }

  /**
   * Resolves the caller's Core principal and asks Core whether it holds
   * `permission`. Returns undefined only when no Core verifier is configured
   * (development); every refusal is audited under `refused` before it is thrown.
   */
  async function authorize(
    req: IncomingMessage,
    permission: ToolPermission,
    audited: { action: AuditAction; subject: string; correlationId: string },
  ): Promise<RunInitiator | undefined> {
    if (!options.coreIdentity) return undefined;
    try {
      const credential = sessionCredentialOf(req.headers[CORE_SESSION_HEADER]);
      if (!credential) {
        throw new HttpError(`this action needs the caller's Core session in ${CORE_SESSION_HEADER}`, 401, 'CORE_SESSION_REQUIRED');
      }
      let principal;
      try {
        principal = await options.coreIdentity(credential, { correlationId: audited.correlationId });
      } catch (error) {
        if (error instanceof IdentityUnavailable) throw new HttpError(error.message, 503, error.code, { 'retry-after': '5' });
        throw error;
      }
      if (!principal) throw new HttpError('Core did not accept the session', 401, 'CORE_SESSION_REJECTED');
      const rules = permission === 'tools.execute' ? runAuthorization : approveAuthorization;
      if (permission === 'tools.approve' && !approverRuleConfigured) {
        throw new HttpError('no approver rule is configured (Core tool-permission check or approver roles); nobody can approve', 503, 'APPROVALS_UNAVAILABLE');
      }
      const gap = authorizationGap(principal, rules);
      if (gap) throw new HttpError(gap, 403, 'CORE_PERMISSION_MISSING');
      if (options.toolAccess) {
        let answer;
        try {
          answer = await options.toolAccess(credential, { permission, correlationId: audited.correlationId, ...(options.organizationId ? { organizationId: options.organizationId } : {}) });
        } catch (error) {
          if (error instanceof IdentityUnavailable) throw new HttpError(error.message, 503, error.code, { 'retry-after': '5' });
          throw error;
        }
        if (!answer) throw new HttpError('Core did not accept the session', 401, 'CORE_SESSION_REJECTED');
        if (answer.principalId !== principal.principal_id) {
          throw new HttpError('Core answered the tool-permission check for a different principal', 503, 'IDENTITY_UNAVAILABLE', { 'retry-after': '5' });
        }
        if (!answer.allowed) throw new HttpError(`principal ${principal.principal_id} lacks the Core tool permission ${permission}`, 403, 'CORE_PERMISSION_MISSING');
      }
      return initiatorOf(principal, nowIso());
    } catch (error) {
      if (error instanceof HttpError) {
        record({
          action: audited.action,
          outcome: 'refused',
          actor: { kind: 'admin-token' },
          subject: audited.subject,
          correlationId: audited.correlationId,
          detail: { permission, code: error.code, status: error.status, message: error.message },
        });
      }
      throw error;
    }
  }

  function reasonOf(body: unknown): string {
    const reason = (body as { reason?: unknown } | null)?.reason;
    if (typeof reason !== 'string' || reason.trim().length < 3 || reason.length > 1000) {
      throw new HttpError('reason must be 3 to 1000 characters', 400, 'INVALID_REASON');
    }
    return reason.trim();
  }

  /**
   * Records the end of a run. A run that ended cannot be un-run, so a failed
   * append is not swallowed: the entry goes to the outbox (persisted with the
   * state, flushed before the next entry), the plane is degraded, and the
   * caller reports `audit.recorded: false`.
   */
  function finishAudit(run: RunRecord): { recorded: boolean; error?: string } {
    const outcome = recordOrQueue({
        action: 'run.finished',
        outcome: run.status === 'verified' ? 'completed' : run.status === 'cancelled' ? 'refused' : 'failed',
        actor: run.initiator ? actorOf('admin', run.initiator) : { kind: 'admin-token' },
        subject: run.id,
        ...(run.correlationId ? { correlationId: run.correlationId } : {}),
        detail: {
          planId: run.planId,
          status: run.status,
          ...(run.failure ? { failure: run.failure } : {}),
          ...(run.approvals?.length ? { approvals: [...run.approvals] } : {}),
          ...(run.cancellation ? { cancellation: { ...run.cancellation } } : {}),
        },
      });
    return outcome.recorded ? { recorded: true } : { recorded: false, error: outcome.error };
  }

  const RISKS: RiskClass[] = ['low', 'medium', 'high', 'critical'];
  const REQUIRED_BOUNDARY: Record<RiskClass, 'namespace-sandbox' | 'vm'> = { low: 'namespace-sandbox', medium: 'namespace-sandbox', high: 'namespace-sandbox', critical: 'vm' };

  async function capabilities() {
    let runner: Record<string, unknown>;
    let runnerTiers: Record<string, { runs: boolean; boundary: string | null; reason?: string }> | null = null;
    let runnerProduction: boolean | null = null;
    if (!options.runnerUrl && !options.executor) runner = { configured: false, reachable: false, error: 'no runner configured' };
    else if (!executor.capabilities) runner = { configured: true, reachable: false, error: 'executor reports no capabilities' };
    else {
      try {
        const caps = await executor.capabilities();
        runnerTiers = caps.tiers;
        runnerProduction = caps.production;
        runner = { configured: true, reachable: true, capabilities: caps };
      } catch (error) {
        runner = { configured: true, reachable: false, error: (error as Error).message };
      }
    }
    const engaged = killSwitch.engaged;
    const tiers: Record<string, unknown> = {};
    for (const risk of RISKS) {
      const reasons: string[] = [];
      const alwaysApproval = risk === 'high' || risk === 'critical';
      if (engaged) reasons.push('kill switch engaged');
      const tier = runnerTiers?.[risk];
      if (!tier) reasons.push('runner capabilities unknown');
      else if (!tier.runs) reasons.push(`runner refuses ${risk}: ${tier.reason ?? 'no reason given'}`);
      else if (production && runnerProduction !== true) reasons.push('runner is not in production posture');
      else if (production && !(risk === 'critical' ? tier.boundary === 'vm' : tier.boundary === 'namespace-sandbox' || tier.boundary === 'vm')) {
        reasons.push(`${risk} requires ${REQUIRED_BOUNDARY[risk]} in production; runner provides ${tier.boundary ?? 'nothing'}`);
      }
      if (degraded || audit.failure) reasons.push(`tool plane degraded: ${degraded?.reason ?? audit.failure}`);
      if (alwaysApproval && !approvalsEnabled) reasons.push('human approval required and approvals are not enabled (needs a Core verifier and an approver rule)');
      tiers[risk] = {
        executable: reasons.length === 0,
        approval: alwaysApproval ? 'always' : 'when-unscanned-or-patched',
        boundary: tier?.boundary ?? null,
        reasons,
      };
    }
    return {
      service: 'wasla-tool-plane',
      production,
      killSwitch: killSwitch.state(),
      identity: { coreSession: Boolean(options.coreIdentity), coreToolPermissions: Boolean(options.toolAccess), organizationId: options.organizationId ?? null },
      approvals: { enabled: approvalsEnabled, defaultTtlMs: approvalTtl, maxTtlMs: MAX_APPROVAL_TTL_MS, selfApproval: false, singleUse: true },
      cancel: { supported: true, runnerCancel: Boolean(executor.cancel) },
      audit: { entries: audit.length, head: audit.head(), persistent: Boolean(options.stateDir), pending: pendingAudit.length, failure: audit.failure },
      durability: { degraded: degraded ? { ...degraded } : null, writable: !degraded && !audit.failure },
      evidenceStore: replicator
        ? { configured: true, optedOut: false, anchoredTo: replicator.anchoredTo(), ...replicator.status() }
        : { configured: false, optedOut: Boolean(options.evidenceStoreOptOut) },
      runner,
      tiers,
      activeRuns: orchestrator.activeRunIds().length,
    };
  }

  const handle = async (req: IncomingMessage, res: ServerResponse): Promise<void> => {
    // Parsed inside the try: an absolute-form request target the WHATWG URL
    // parser rejects (e.g. `GET http://a:99999/`) used to throw out of this
    // async handler as an unhandled rejection and kill the process before
    // authentication.
    let url: URL;
    try {
      url = new URL(req.url ?? '/', 'http://localhost');
    } catch {
      return json(res, 400, { error: 'bad_request', message: 'invalid request target' });
    }
    const path = url.pathname;
    try {
      if (req.method === 'GET' && path === '/healthz') {
        return json(res, 200, { ok: true, at: nowIso(), kinds: supportedKinds() });
      }

      const client = req.socket.remoteAddress ?? 'unknown';
      if (rateLimited(client)) {
        throw new HttpError('too many requests', 429, 'RATE_LIMITED', { 'retry-after': '60' });
      }
      if (!path.startsWith('/v1/')) return json(res, 404, { error: 'not_found', path });
      const role = roleOf(req);
      if (!role) {
        throw new HttpError('missing or invalid bearer token', 401, 'UNAUTHORIZED', { 'www-authenticate': 'Bearer' });
      }
      const evidenceOnlyRoute = req.method === 'POST' && path === '/v1/evidence';
      if (role === 'evidence' && !evidenceOnlyRoute) {
        throw new HttpError('this token may only post evidence', 403, 'FORBIDDEN');
      }
      if (req.method !== 'GET' && !/^application\/json\b/i.test(req.headers['content-type'] ?? '')) {
        throw new HttpError('content-type must be application/json', 415, 'UNSUPPORTED_MEDIA_TYPE');
      }

      if (req.method === 'GET' && path === '/v1/tools') {
        const tools = registry.list({
          text: url.searchParams.get('q') ?? undefined,
          kind: (url.searchParams.get('kind') as never) ?? undefined,
          state: (url.searchParams.get('state') as never) ?? undefined,
          capability: url.searchParams.get('capability') ?? undefined,
        });
        return json(res, 200, {
          count: tools.length,
          tools: tools.map((record) => ({
            id: record.manifest.id,
            name: record.manifest.name,
            kind: record.manifest.kind,
            state: record.state,
            risk: isolationProfile({ manifest: record.manifest, scan: record.scan }).risk,
            capabilities: record.manifest.capabilities.map((capability) => capability.name),
            evidence: record.evidenceIds.length,
          })),
          discrepancies: registry.discrepancies(),
        });
      }

      if (req.method === 'GET' && path === '/v1/audit') {
        const audit = registry.audit();
        return json(res, 200, { ...audit, ok: true });
      }

      if (req.method === 'POST' && path === '/v1/tools') {
        const manifest = (await readBody(req, maxBody)) as ToolManifest;
        // Validate, then plan, then insert: a manifest no adapter can ingest
        // must leave no record, so it cannot occupy the id.
        const problems = manifestProblems(manifest);
        if (problems.length > 0) {
          throw new HttpError(`invalid tool manifest: ${problems[0]}`, 422, 'INVALID_MANIFEST');
        }
        const profile = isolationProfile({ manifest });
        const plan = planInstall(manifest, profile);
        assertWritable();
        try {
          registry.checkRegister(manifest);
        } catch (error) {
          record({ action: 'tool.registered', outcome: 'refused', actor: actorOf(role), subject: String(manifest.id), detail: { code: (error as { code?: string }).code ?? 'error', message: (error as Error).message } });
          throw error;
        }
        const registered = commit(
          { action: 'tool.registered', outcome: 'accepted', actor: actorOf(role), subject: manifest.id, detail: { digest: manifest.source.digest, risk: profile.risk } },
          () => registry.register(manifest),
        );
        return json(res, 201, { id: registered.manifest.id, state: registered.state, installPlan: plan, isolation: profile });
      }

      const transition = /^\/v1\/tools\/([^/]+)\/transition$/.exec(path);
      if (req.method === 'POST' && transition) {
        const body = (await readBody(req, maxBody)) as { to: string; evidenceId: string; actor?: unknown };
        const toolId = decodeURIComponent(transition[1]!);
        const correlationId = correlationOf(req, res);
        assertWritable();
        // With Core configured the actor is the authenticated principal, never a
        // body string: a control-token holder could otherwise name any operator
        // listed in OPERATORS. A body `actor` is accepted only if it says the same.
        let by: RunInitiator | undefined;
        let actor = body.actor as string;
        if (options.coreIdentity) {
          by = await authorize(req, 'tools.approve', { action: 'tool.transition', subject: toolId, correlationId });
          if (body.actor !== undefined && body.actor !== by!.principalId) {
            const message = `actor "${String(body.actor)}" is not the authenticated principal ${by!.principalId}`;
            record({ action: 'tool.transition', outcome: 'refused', actor: actorOf(role, by), subject: toolId, correlationId, detail: { code: 'ACTOR_MISMATCH', to: body.to, evidenceId: body.evidenceId, claimed: String(body.actor), message } });
            throw new HttpError(message, 403, 'ACTOR_MISMATCH');
          }
          actor = by!.principalId;
        }
        let from: string;
        try {
          from = registry.checkTransition({ id: toolId, to: body.to as never, evidenceId: body.evidenceId, actor }).record.state;
        } catch (error) {
          record({ action: 'tool.transition', outcome: 'refused', actor: actorOf(role, by), subject: toolId, correlationId, detail: { to: body.to, evidenceId: body.evidenceId, operator: actor, message: (error as Error).message } });
          throw error;
        }
        const moved = commit(
          { action: 'tool.transition', outcome: 'accepted', actor: actorOf(role, by), subject: toolId, correlationId, detail: { from, to: body.to, evidenceId: body.evidenceId, operator: actor } },
          () => registry.transition({ id: toolId, to: body.to as never, evidenceId: body.evidenceId, actor }),
        );
        return json(res, 200, { id: moved.manifest.id, state: moved.state });
      }

      if (req.method === 'POST' && path === '/v1/evidence') {
        const body = (await readBody(req, maxBody)) as Parameters<EvidenceLedger['append']>[0];
        const machine = machineKinds.includes(body.kind);
        if (machine) {
          if (!options.evidenceToken) {
            throw new HttpError(
              `evidence kind "${body.kind}" cannot be posted over HTTP: no ingestion pipeline credential is configured`,
              403,
              'EVIDENCE_NOT_ACCEPTED_HERE',
            );
          }
          // Only the pipeline credential: the control (admin) token must not
          // be able to self-certify a scan/install/health result for a tool it
          // also promotes (separation of duties).
          if (role !== 'evidence') {
            throw new HttpError('machine evidence needs the ingestion pipeline credential', 403, 'FORBIDDEN');
          }
          if (!evidenceIssuers.has(body.issuer)) {
            throw new HttpError(
              `issuer "${body.issuer}" is not a configured evidence source`,
              403,
              'UNTRUSTED_EVIDENCE_ISSUER',
            );
          }
        } else if (!acceptedKinds.includes(body.kind)) {
          throw new HttpError(`evidence kind "${body.kind}" cannot be posted here`, 403, 'EVIDENCE_NOT_ACCEPTED_HERE');
        }
        assertWritable();
        const prepared = ledger.prepare(body);
        const appended = commit(
          { action: 'evidence.posted', outcome: 'accepted', actor: actorOf(role), subject: prepared.subject, detail: { evidenceId: prepared.id, hash: prepared.hash, kind: prepared.kind, phase: prepared.phase, issuer: prepared.issuer } },
          () => ledger.commit(prepared),
        );
        return json(res, 201, { id: appended.id, hash: appended.hash, phase: appended.phase });
      }

      if (req.method === 'POST' && path === '/v1/plans') {
        const task = (await readBody(req, maxBody)) as TaskSpec;
        const plan = orchestrator.plan(task);
        return json(res, 201, { plan });
      }

      const runStart = /^\/v1\/plans\/([^/]+)\/runs$/.exec(path);
      if (req.method === 'POST' && runStart) {
        const correlationId = correlationOf(req, res);
        const planId = decodeURIComponent(runStart[1]!);
        if (killSwitch.engaged) {
          record({ action: 'run.refused', outcome: 'refused', actor: { kind: 'admin-token' }, subject: planId, correlationId, detail: { code: 'KILL_SWITCH_ENGAGED', reason: killSwitch.state().reason } });
          throw new HttpError(`kill switch engaged: ${killSwitch.state().reason}`, 423, 'KILL_SWITCH_ENGAGED');
        }
        assertWritable();
        const initiator = await authorize(req, 'tools.execute', { action: 'run.refused', subject: planId, correlationId });
        const plan = orchestrator.getPlan(planId);
        // Re-checked after the await: the plane may have degraded or the switch engaged meanwhile.
        assertWritable();
        if (killSwitch.engaged) {
          record({ action: 'run.refused', outcome: 'refused', actor: actorOf(role, initiator), subject: planId, correlationId, detail: { code: 'KILL_SWITCH_ENGAGED', reason: killSwitch.state().reason } });
          throw new HttpError(`kill switch engaged: ${killSwitch.state().reason}`, 423, 'KILL_SWITCH_ENGAGED');
        }
        // Refused before the write-ahead entry, so no `run.requested` is left without a run.
        orchestrator.assertRunCapacity();
        // Write-ahead: the request is durable before anything runs.
        record({ action: 'run.requested', outcome: 'accepted', actor: actorOf(role, initiator), subject: planId, correlationId, detail: { inputsDigest: orchestrator.planInputsDigest(planId) } });
        const { record: live, done } = orchestrator.start(plan, { correlationId, ...(initiator ? { initiator } : {}) });
        const finished = done.then((run) => ({ run, audit: finishAudit(run) }));
        if (url.searchParams.get('wait') === 'false') {
          finished.catch(() => undefined);
          return json(res, 202, { run: live });
        }
        const { run, audit: finishedAudit } = await finished;
        return json(res, run.status === 'verified' ? 200 : 409, { run, audit: finishedAudit });
      }

      const runCancel = /^\/v1\/runs\/([^/]+)\/cancel$/.exec(path);
      if (req.method === 'POST' && runCancel) {
        const correlationId = correlationOf(req, res);
        const runId = decodeURIComponent(runCancel[1]!);
        const body = await readBody(req, maxBody);
        const reason = reasonOf(body);
        const target = orchestrator.getRun(runId);
        let by: RunInitiator | undefined;
        if (options.coreIdentity) {
          // The initiator may cancel its own run; anyone else needs tools.approve.
          const asExecutor = await authorize(req, 'tools.execute', { action: 'run.cancel-requested', subject: runId, correlationId }).catch((error: unknown) => {
            if (error instanceof HttpError && error.status === 403) return null;
            throw error;
          });
          by = asExecutor && asExecutor.principalId === target.initiator?.principalId
            ? asExecutor
            : await authorize(req, 'tools.approve', { action: 'run.cancel-requested', subject: runId, correlationId });
        }
        const live = orchestrator.getRun(runId);
        if (live.status !== 'running' || !orchestrator.activeRunIds().includes(runId)) {
          const message = `run ${runId} is ${live.status}; only a running run can be cancelled`;
          record({ action: 'run.cancel-requested', outcome: 'refused', actor: actorOf(role, by), subject: runId, correlationId, detail: { code: 'RUN_NOT_RUNNING', message } });
          throw new HttpError(message, 409, 'RUN_NOT_RUNNING');
        }
        // Stopping is the safe side: the cancellation is audited first when
        // the log can take it, and still happens (outbox, degraded) when not.
        const audited = recordOrQueue({ action: 'run.cancel-requested', outcome: 'accepted', actor: actorOf(role, by), subject: runId, correlationId, detail: { reason } });
        const cancelled = orchestrator.cancel(runId, { by: by?.principalId ?? 'admin-token', reason });
        return json(res, 202, { run: cancelled, audit: audited.recorded ? { recorded: true } : { recorded: false, error: audited.error } });
      }

      const runGet = /^\/v1\/runs\/([^/]+)$/.exec(path);
      if (req.method === 'GET' && runGet) {
        return json(res, 200, { run: orchestrator.getRun(decodeURIComponent(runGet[1]!)) });
      }

      if (req.method === 'GET' && path === '/v1/capabilities') {
        return json(res, 200, await capabilities());
      }

      if (req.method === 'GET' && path === '/v1/evidence-store/health') {
        if (!replicator) return json(res, 200, { configured: false, optedOut: Boolean(options.evidenceStoreOptOut), destinations: [] });
        return json(res, 200, { configured: true, ...(await replicator.health()) });
      }

      if (req.method === 'GET' && path === '/v1/kill-switch') {
        return json(res, 200, { killSwitch: killSwitch.state(), activeRuns: orchestrator.activeRunIds() });
      }

      if (req.method === 'POST' && path === '/v1/kill-switch') {
        const correlationId = correlationOf(req, res);
        const body = (await readBody(req, maxBody)) as { engaged?: unknown };
        if (typeof body.engaged !== 'boolean') throw new HttpError('engaged must be a boolean', 400, 'INVALID_REQUEST');
        const reason = reasonOf(body);
        if (body.engaged) {
          // Stopping must not depend on Core: the admin credential is enough.
          // A Core session, when sent and valid, is recorded as well.
          let by: RunInitiator | undefined;
          const credential = sessionCredentialOf(req.headers[CORE_SESSION_HEADER]);
          if (credential && options.coreIdentity) {
            try {
              const principal = await options.coreIdentity(credential, { correlationId });
              if (principal) by = initiatorOf(principal, nowIso());
            } catch {
              // Core down: engage anyway, recorded as the admin credential.
            }
          }
          const actor = actorOf(role, by);
          const next = killSwitch.prepare(true, actor, reason);
          const toCancel = orchestrator.activeRunIds();
          // Audit first; stopping is never refused because the log or the
          // disk failed: an unwritable entry goes to the outbox (degraded),
          // and an engage that reached the log but not state.json is
          // re-applied on restart.
          const audited = recordOrQueue({ action: 'kill-switch.engaged', outcome: 'accepted', actor, subject: 'kill-switch', correlationId, detail: { reason, changed: next.changed, generation: next.state.generation, cancelledRuns: toCancel } });
          let state = next.state;
          let durable = true;
          try {
            if (next.changed) state = killSwitch.commit(next.state).state;
          } catch (error) {
            if (!(error instanceof StoreError)) throw error;
            // In memory the switch is engaged; it just is not on disk yet.
            durable = false;
            state = killSwitch.state();
            degrade(`state write failed while engaging the kill switch (${error.message})`);
          }
          const cancelledRuns = orchestrator.cancelAll({ by: by?.principalId ?? 'admin-token', reason: `kill switch: ${reason}` });
          const runner = await signalRunner(true, reason);
          return json(res, 200, {
            killSwitch: state,
            cancelledRuns,
            runner,
            durable,
            audit: audited.recorded ? { recorded: true } : { recorded: false, error: audited.error },
            ...(audited.recorded ? {} : { auditError: audited.error }),
          });
        }
        let by: RunInitiator | undefined;
        if (options.coreIdentity) {
          by = await authorize(req, 'tools.approve', { action: 'kill-switch.refused', subject: 'kill-switch', correlationId });
        }
        const actor = actorOf(role, by);
        // Resuming is the consequential act: no durable audit entry, no release.
        const next = killSwitch.prepare(false, actor, reason);
        const { state } = commit(
          { action: 'kill-switch.released', outcome: 'accepted', actor, subject: 'kill-switch', correlationId, detail: { reason, changed: next.changed, generation: next.state.generation } },
          () => (next.changed ? killSwitch.commit(next.state) : { state: killSwitch.state(), changed: false }),
        );
        const runner = await signalRunner(false, reason);
        return json(res, 200, { killSwitch: state, runner });
      }

      if (req.method === 'POST' && path === '/v1/approvals') {
        const correlationId = correlationOf(req, res);
        const body = (await readBody(req, maxBody)) as { planId?: unknown; ttlMs?: unknown };
        if (typeof body.planId !== 'string') throw new HttpError('planId is required', 400, 'INVALID_REQUEST');
        if (killSwitch.engaged) {
          record({ action: 'approval.requested', outcome: 'refused', actor: { kind: 'admin-token' }, subject: body.planId, correlationId, detail: { code: 'KILL_SWITCH_ENGAGED' } });
          throw new HttpError(`kill switch engaged: ${killSwitch.state().reason}`, 423, 'KILL_SWITCH_ENGAGED');
        }
        if (!approvalsEnabled) {
          record({ action: 'approval.requested', outcome: 'refused', actor: { kind: 'admin-token' }, subject: body.planId, correlationId, detail: { code: 'APPROVALS_UNAVAILABLE' } });
          throw new HttpError('approvals need a Core verifier and an approver rule; approval-gated tools stay refused', 503, 'APPROVALS_UNAVAILABLE');
        }
        const requester = (await authorize(req, 'tools.execute', { action: 'approval.requested', subject: body.planId, correlationId }))!;
        const plan = orchestrator.getPlan(body.planId);
        assertWritable();
        try {
          // The digest is recomputed from the plan's frozen inputs (and
          // checked against the digest taken when the plan was made): what
          // the approver is shown is exactly what a run will execute.
          const prepared = approvals.prepareRequest({
            planId: plan.id,
            inputsDigest: orchestrator.planInputsDigest(plan.id),
            bindings: orchestrator.approvalBindings(plan.id),
            requester,
            ttlMs: body.ttlMs === undefined ? approvalTtl : (body.ttlMs as number),
          });
          const approval = commit(
            { action: 'approval.requested', outcome: 'accepted', actor: actorOf(role, requester), subject: prepared.id, correlationId, detail: { planId: plan.id, bindings: prepared.bindings, expiresAt: prepared.expiresAt, inputsDigest: prepared.inputsDigest } },
            () => approvals.commitRequest(prepared),
          );
          return json(res, 201, { approval, inputs: orchestrator.planInputs(plan.id) });
        } catch (error) {
          if (error instanceof ControlError) {
            record({ action: 'approval.requested', outcome: 'refused', actor: actorOf(role, requester), subject: plan.id, correlationId, detail: { code: error.code, message: error.message } });
          }
          throw error;
        }
      }

      if (req.method === 'GET' && path === '/v1/approvals') {
        const status = url.searchParams.get('status') ?? undefined;
        const planId = url.searchParams.get('planId') ?? undefined;
        const list = approvals.list({ ...(status ? { status: status as ApprovalStatus } : {}), ...(planId ? { planId } : {}) });
        return json(res, 200, { count: list.length, approvals: list });
      }

      const approvalGet = /^\/v1\/approvals\/([^/]+)$/.exec(path);
      if (req.method === 'GET' && approvalGet) {
        return json(res, 200, { approval: approvals.get(decodeURIComponent(approvalGet[1]!)) });
      }

      const approvalDecision = /^\/v1\/approvals\/([^/]+)\/decision$/.exec(path);
      if (req.method === 'POST' && approvalDecision) {
        const correlationId = correlationOf(req, res);
        const id = decodeURIComponent(approvalDecision[1]!);
        const body = (await readBody(req, maxBody)) as { decision?: unknown; reason?: unknown };
        if (body.decision !== 'grant' && body.decision !== 'deny') throw new HttpError('decision must be "grant" or "deny"', 400, 'INVALID_DECISION');
        if (killSwitch.engaged && body.decision === 'grant') {
          record({ action: 'approval.granted', outcome: 'refused', actor: { kind: 'admin-token' }, subject: id, correlationId, detail: { code: 'KILL_SWITCH_ENGAGED' } });
          throw new HttpError(`kill switch engaged: ${killSwitch.state().reason}`, 423, 'KILL_SWITCH_ENGAGED');
        }
        const action: AuditAction = body.decision === 'grant' ? 'approval.granted' : 'approval.denied';
        if (!approvalsEnabled) {
          record({ action, outcome: 'refused', actor: { kind: 'admin-token' }, subject: id, correlationId, detail: { code: 'APPROVALS_UNAVAILABLE' } });
          throw new HttpError('approvals need a Core verifier and an approver rule', 503, 'APPROVALS_UNAVAILABLE');
        }
        const approver = (await authorize(req, 'tools.approve', { action, subject: id, correlationId }))!;
        assertWritable();
        if (killSwitch.engaged && body.decision === 'grant') throw new HttpError(`kill switch engaged: ${killSwitch.state().reason}`, 423, 'KILL_SWITCH_ENGAGED');
        try {
          const next = approvals.prepareDecision(id, { approver, decision: body.decision, reason: typeof body.reason === 'string' ? body.reason : '' });
          const approval = commit(
            { action, outcome: 'accepted', actor: actorOf(role, approver), subject: id, correlationId, detail: { planId: next.planId, reason: next.reason, requestedBy: next.requestedBy.principalId, inputsDigest: next.inputsDigest, decidedAt: next.decidedAt } },
            () => approvals.commitDecision(next),
          );
          return json(res, 200, { approval });
        } catch (error) {
          if (error instanceof ControlError) {
            record({ action, outcome: 'refused', actor: actorOf(role, approver), subject: id, correlationId, detail: { code: error.code, message: error.message } });
          }
          throw error;
        }
      }

      if (req.method === 'GET' && path === '/v1/audit-log') {
        const after = Number(url.searchParams.get('after') ?? 0);
        const limit = Number(url.searchParams.get('limit') ?? 100);
        if (!Number.isInteger(after) || after < 0 || !Number.isInteger(limit) || limit < 1 || limit > 1000) {
          throw new HttpError('after must be a non-negative integer and limit 1..1000', 400, 'INVALID_REQUEST');
        }
        const action = url.searchParams.get('action') ?? undefined;
        const subject = url.searchParams.get('subject') ?? undefined;
        const verification = audit.verify();
        return json(res, 200, {
          entries: audit.list({ after, limit, ...(subject ? { subject } : {}), ...(action ? { action: action as AuditAction } : {}) }),
          length: verification.length,
          head: verification.head,
          chain: { ok: verification.ok, problem: verification.problem },
          pending: pendingAudit.length,
          degraded: degraded ? { ...degraded } : null,
        });
      }

      return json(res, 404, { error: 'not_found', path });
    } catch (error) {
      if (error instanceof HttpError) {
        for (const [name, value] of Object.entries(error.headers)) res.setHeader(name, value);
        return json(res, error.status, { error: error.code, message: error.message });
      }
      if (error instanceof ControlError) {
        return json(res, error.status, { error: error.code, message: error.message });
      }
      if ((error as Error).name === 'AuditError') {
        return json(res, 503, { error: (error as Error & { code: string }).code, message: 'audit log unavailable; the action was not performed' });
      }
      const known = error as Error & { code?: string };
      const status =
        known.code === 'UNKNOWN_TOOL' || known.code === 'UNKNOWN_EVIDENCE' || known.code === 'unknown plan'
          ? 404
          : known.code === 'INVALID_MANIFEST'
            ? 422
            : known.code === 'ACTOR_UNAUTHORIZED' || known.code === 'ACTOR_REQUIRED'
              ? 403
              : known.code === 'PLAN_LIMIT' || known.code === 'RUN_LIMIT'
                ? 503
                : 400;
      return json(res, status, { error: known.code ?? 'bad_request', message: known.message });
    }
  };

  // Last line of defence: the handler is async, so anything that escapes it
  // (including a throw from the error reply itself) would be an unhandled
  // rejection, which terminates the plane. Answer 500 and keep serving; if a
  // reply was already started, drop only this connection.
  const server = createServer((req, res) => {
    handle(req, res).catch((error: unknown) => {
      process.stderr.write(`${JSON.stringify({ msg: 'tool-plane request handler failed', error: (error as Error)?.message ?? String(error) })}\n`);
      try {
        if (res.headersSent) res.destroy();
        else json(res, 500, { error: 'internal_error', message: 'internal error' });
      } catch {
        res.destroy();
      }
    });
  });

  if (replicator) {
    if (options.evidenceReplication?.autoStart !== false) replicator.start();
    server.on('close', () => void replicator.stop());
  }

  return { server, ledger, registry, orchestrator, options, audit, approvals, killSwitch, initialRunnerSignal, replicator };
}

/**
 * `EVIDENCE_TOKEN` / `EVIDENCE_ISSUERS` (docs/INGESTION_RUNBOOK.md): the
 * ingestion pipeline credential and the issuer names it may attest. Unset:
 * machine evidence cannot be posted over HTTP at all. A token without issuers
 * would accept nothing, so it is refused as a configuration error.
 */
export function evidencePipelineFromEnv(env: NodeJS.ProcessEnv): Pick<ServerOptions, 'evidenceToken' | 'evidenceIssuers'> {
  const token = env.EVIDENCE_TOKEN;
  const issuers = env.EVIDENCE_ISSUERS?.split(',').map((entry) => entry.trim()).filter(Boolean) ?? [];
  if (!token) {
    if (issuers.length > 0) throw new Error('EVIDENCE_ISSUERS is set without EVIDENCE_TOKEN');
    return {};
  }
  if (issuers.length === 0) throw new Error('EVIDENCE_TOKEN is set without EVIDENCE_ISSUERS: no issuer could be attested');
  for (const other of ['TOOL_PLANE_TOKEN', 'RUNNER_TOKEN']) {
    if (env[other] && env[other] === token) throw new Error(`EVIDENCE_TOKEN must not equal ${other}`);
  }
  return { evidenceToken: token, evidenceIssuers: issuers };
}

const isMain = process.argv[1]?.endsWith('server.ts') || process.argv[1]?.endsWith('server.js');
if (isMain) {
  const port = Number(process.env.PORT ?? 8095);
  if (!process.env.TOOL_PLANE_TOKEN) {
    process.stderr.write('TOOL_PLANE_TOKEN is required\n');
    process.exit(1);
  }
  let production: boolean;
  try {
    production = postureFromEnv(process.env) === 'production';
  } catch (error) {
    process.stderr.write(`${(error as Error).message}\n`);
    process.exit(1);
  }
  const coreUrl = process.env.CORE_URL;
  if (coreUrl && production && !coreUrl.startsWith('https://')) {
    process.stderr.write('CORE_URL must be https in production\n');
    process.exit(1);
  }
  const timeout = process.env.CORE_TIMEOUT_MS === undefined ? undefined : Number(process.env.CORE_TIMEOUT_MS);
  if (timeout !== undefined && (!Number.isFinite(timeout) || timeout < 100 || timeout > 30000)) {
    process.stderr.write('CORE_TIMEOUT_MS must be between 100 and 30000\n');
    process.exit(1);
  }
  const roles = process.env.TOOL_RUN_ROLES?.split(',').map((entry) => entry.trim()).filter(Boolean) as CoreRole[] | undefined;
  const approveRoles = process.env.TOOL_APPROVE_ROLES?.split(',').map((entry) => entry.trim()).filter(Boolean) as CoreRole[] | undefined;
  const organizationId = process.env.TOOL_ORGANIZATION_ID || undefined;
  const ttl = process.env.TOOL_APPROVAL_TTL_MS === undefined ? undefined : Number(process.env.TOOL_APPROVAL_TTL_MS);
  // Core's tool-permission check is on whenever Core is configured; it can be
  // switched off only outside production (TOOL_CORE_PERMISSIONS=0), e.g.
  // against a Core that predates ADR 0033.
  const toolPermissions = Boolean(coreUrl) && (production || process.env.TOOL_CORE_PERMISSIONS !== '0');
  const coreOptions = coreUrl ? { baseUrl: coreUrl, ...(timeout !== undefined ? { timeoutMs: timeout } : {}) } : undefined;
  let plane: ReturnType<typeof createToolPlane>;
  try {
    const evidenceOff = process.env.WASLA_EVIDENCE_STORE === 'off';
    const evidenceConfigured = Object.keys(process.env).some((name) => name.startsWith('WASLA_EVIDENCE_') && name !== 'WASLA_EVIDENCE_STORE');
    if (evidenceOff && evidenceConfigured) throw new Error('WASLA_EVIDENCE_STORE=off with WASLA_EVIDENCE_* set: choose one');
    // Key separation: the WORM writer key is not any plane credential.
    const wormSecret = process.env.WASLA_EVIDENCE_S3_SECRET_ACCESS_KEY;
    for (const other of ['TOOL_PLANE_TOKEN', 'RUNNER_TOKEN']) {
      if (wormSecret && process.env[other] && process.env[other] === wormSecret) throw new Error(`WASLA_EVIDENCE_S3_SECRET_ACCESS_KEY must not equal ${other}`);
    }
    const evidenceStore = !evidenceOff && (evidenceConfigured || production) ? evidenceStoreFromEnv(process.env) : undefined;
    plane = createToolPlane({
    ...(evidenceStore ? { evidenceStore } : {}),
    ...(evidenceOff ? { evidenceStoreOptOut: true } : {}),
    production,
    ...(coreOptions ? { coreIdentity: coreIdentityVerifier(coreOptions) } : {}),
    ...(coreOptions && toolPermissions ? { toolAccess: coreToolAccessChecker(coreOptions) } : {}),
    ...(organizationId ? { organizationId } : {}),
    ...(ttl !== undefined ? { approvalTtlMs: ttl } : {}),
    ...(approveRoles && approveRoles.length > 0 ? { approveAuthorization: { allowedRoles: approveRoles } } : {}),
    runAuthorization: {
      ...(process.env.TOOL_RUN_PERMISSION ? { requiredPermission: process.env.TOOL_RUN_PERMISSION } : {}),
      ...(roles && roles.length > 0 ? { allowedRoles: roles } : {}),
    },
    adminToken: process.env.TOOL_PLANE_TOKEN,
    runnerUrl: process.env.RUNNER_URL,
    runnerToken: process.env.RUNNER_TOKEN,
    stateDir: process.env.STATE_DIR,
    operators: process.env.OPERATORS?.split(',').map((entry) => entry.trim()).filter(Boolean),
    ...evidencePipelineFromEnv(process.env),
    });
  } catch (error) {
    process.stderr.write(`${JSON.stringify({ msg: 'tool-plane refused to start', error: (error as Error).message })}\n`);
    process.exit(1);
  }
  const { server } = plane;
  server.listen(port, '127.0.0.1', () => {
    process.stdout.write(`tool-plane listening on http://127.0.0.1:${port}\n`);
  });
}

export { randomUUID };
