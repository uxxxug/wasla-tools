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
import { ToolRegistry } from './registry.js';
import { Orchestrator, type Executor } from './orchestrator.js';
import { isolationProfile } from './policy.js';
import { planInstall, supportedKinds } from './adapters/index.js';
import { manifestProblems } from './validate.js';
import { SnapshotStore, type PlaneSnapshot } from './store.js';
import { runnerClient } from './runner/client.js';
import { correlationIdOf } from './runner/http.js';
import { AuditLog, type AuditAction, type AuditActor, type AuditInput } from './audit.js';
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
   * tier). Defaults to `NODE_ENV === 'production'`.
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
}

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
  const nowIso = () => (options.now ?? (() => new Date()))().toISOString();

  const store = options.stateDir ? new SnapshotStore(`${options.stateDir}/state.json`) : null;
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
  const audit = new AuditLog({ ...(options.stateDir ? { file: `${options.stateDir}/audit.log` } : {}), now });

  persist = () => {
    if (!store) return;
    const state: Omit<PlaneSnapshot, 'version' | 'savedAt'> = {
      evidence: ledger.snapshot(),
      records: registry.list(),
      control: { killSwitch: killSwitch.state(), approvals: approvals.snapshot() },
    };
    store.save(state);
  };

  const production = options.production ?? process.env.NODE_ENV === 'production';
  if (production && !options.coreIdentity) {
    throw new Error('production requires a Core identity verifier (CORE_URL): runs must be bound to a Core principal');
  }
  if (production && !options.toolAccess) {
    throw new Error('production requires the Core tool-permission check (POST /v1/tools/access/check): tools.execute must be decided by Core');
  }
  const runAuthorization = options.runAuthorization ?? {};
  const approveAuthorization = options.approveAuthorization ?? {};
  const approvalTtl = options.approvalTtlMs ?? DEFAULT_APPROVAL_TTL_MS;
  if (!Number.isInteger(approvalTtl) || approvalTtl < 60_000 || approvalTtl > MAX_APPROVAL_TTL_MS) {
    throw new Error(`approvalTtlMs must be between 60000 and ${MAX_APPROVAL_TTL_MS}`);
  }
  /** Approvers can be told apart from everyone else only by Core: a tool-permission check or explicit approver rules. */
  const approverRuleConfigured = Boolean(options.toolAccess) || Boolean(approveAuthorization.requiredPermission) || Boolean(approveAuthorization.allowedRoles?.length);
  const approvalsEnabled = Boolean(options.coreIdentity) && approverRuleConfigured;
  const executor = options.executor ?? remoteExecutor(options);

  const record = (input: AuditInput): void => {
    audit.append(input);
  };

  const orchestrator = new Orchestrator({
    registry,
    ledger,
    executor,
    halted: () => (killSwitch.engaged ? (killSwitch.state().reason ?? 'engaged') : null),
    approvals: (ctx) => {
      const verdict = approvals.check({
        planId: ctx.plan.id,
        runId: ctx.runId,
        stepIndex: ctx.step.index,
        toolId: ctx.tool.manifest.id,
        artifactDigest: ctx.tool.manifest.source.digest,
        risk: ctx.isolation.risk,
        ...(ctx.initiator ? { initiator: ctx.initiator } : {}),
      });
      if (verdict.consumed && verdict.approvalId) {
        try {
          record({ action: 'approval.consumed', outcome: 'accepted', actor: { kind: 'system' }, subject: verdict.approvalId, detail: { runId: ctx.runId, toolId: ctx.tool.manifest.id, step: ctx.step.index } });
        } catch {
          return { granted: false, detail: 'audit log unavailable; approval not used' };
        }
      }
      return verdict;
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
      try {
        record({ action: 'runner.signal-failed', outcome: 'failed', actor: { kind: 'system' }, subject: 'kill-switch', detail: { engaged, error: message } });
      } catch {
        // the audit failure is itself surfaced by verify() on the next read
      }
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

  function finishAudit(run: RunRecord): void {
    try {
      record({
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
    } catch (error) {
      process.stderr.write(`${JSON.stringify({ msg: 'audit append failed for run.finished', runId: run.id, error: (error as Error).message })}\n`);
    }
  }

  const RISKS: RiskClass[] = ['low', 'medium', 'high', 'critical'];
  const REQUIRED_BOUNDARY: Record<RiskClass, 'namespace-sandbox' | 'vm'> = { low: 'namespace-sandbox', medium: 'namespace-sandbox', high: 'namespace-sandbox', critical: 'vm' };

  async function capabilities() {
    let runner: Record<string, unknown>;
    let runnerTiers: Record<string, { runs: boolean; boundary: string | null; reason?: string }> | null = null;
    if (!options.runnerUrl && !options.executor) runner = { configured: false, reachable: false, error: 'no runner configured' };
    else if (!executor.capabilities) runner = { configured: true, reachable: false, error: 'executor reports no capabilities' };
    else {
      try {
        const caps = await executor.capabilities();
        runnerTiers = caps.tiers;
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
      else if (production && !(risk === 'critical' ? tier.boundary === 'vm' : tier.boundary === 'namespace-sandbox' || tier.boundary === 'vm')) {
        reasons.push(`${risk} requires ${REQUIRED_BOUNDARY[risk]} in production; runner provides ${tier.boundary ?? 'nothing'}`);
      }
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
      audit: { entries: audit.length, head: audit.head(), persistent: Boolean(options.stateDir) },
      runner,
      tiers,
      activeRuns: orchestrator.activeRunIds().length,
    };
  }

  const server = createServer(async (req, res) => {
    const url = new URL(req.url ?? '/', 'http://localhost');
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
        const registered = registry.register(manifest);
        record({ action: 'tool.registered', outcome: 'accepted', actor: actorOf(role), subject: registered.manifest.id, detail: { digest: registered.manifest.source.digest, risk: profile.risk } });
        return json(res, 201, { id: registered.manifest.id, state: registered.state, installPlan: plan, isolation: profile });
      }

      const transition = /^\/v1\/tools\/([^/]+)\/transition$/.exec(path);
      if (req.method === 'POST' && transition) {
        const body = (await readBody(req, maxBody)) as { to: string; evidenceId: string; actor: string };
        const toolId = decodeURIComponent(transition[1]!);
        let moved;
        try {
          moved = registry.transition({ id: toolId, to: body.to as never, evidenceId: body.evidenceId, actor: body.actor });
        } catch (error) {
          record({ action: 'tool.transition', outcome: 'refused', actor: actorOf(role), subject: toolId, detail: { to: body.to, evidenceId: body.evidenceId, operator: body.actor, message: (error as Error).message } });
          throw error;
        }
        record({ action: 'tool.transition', outcome: 'accepted', actor: actorOf(role), subject: toolId, detail: { to: moved.state, evidenceId: body.evidenceId, operator: body.actor } });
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
          if (role !== 'evidence' && role !== 'admin') {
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
        const appended = ledger.append(body);
        record({ action: 'evidence.posted', outcome: 'accepted', actor: actorOf(role), subject: appended.subject, detail: { evidenceId: appended.id, kind: appended.kind, phase: appended.phase, issuer: appended.issuer } });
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
        const initiator = await authorize(req, 'tools.execute', { action: 'run.refused', subject: planId, correlationId });
        const plan = orchestrator.getPlan(planId);
        record({ action: 'run.requested', outcome: 'accepted', actor: actorOf(role, initiator), subject: planId, correlationId });
        const { record: live, done } = orchestrator.start(plan, { correlationId, ...(initiator ? { initiator } : {}) });
        const finished = done.then((run) => {
          finishAudit(run);
          return run;
        });
        if (url.searchParams.get('wait') === 'false') {
          finished.catch(() => undefined);
          return json(res, 202, { run: live });
        }
        const run = await finished;
        return json(res, run.status === 'verified' ? 200 : 409, { run });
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
        let cancelled;
        try {
          cancelled = orchestrator.cancel(runId, { by: by?.principalId ?? 'admin-token', reason });
        } catch (error) {
          const known = error as Error & { code?: string };
          record({ action: 'run.cancel-requested', outcome: 'refused', actor: actorOf(role, by), subject: runId, correlationId, detail: { code: known.code ?? 'error', message: known.message } });
          if (known.code === 'RUN_NOT_RUNNING') throw new HttpError(known.message, 409, 'RUN_NOT_RUNNING');
          throw error;
        }
        record({ action: 'run.cancel-requested', outcome: 'accepted', actor: actorOf(role, by), subject: runId, correlationId, detail: { reason } });
        return json(res, 202, { run: cancelled });
      }

      const runGet = /^\/v1\/runs\/([^/]+)$/.exec(path);
      if (req.method === 'GET' && runGet) {
        return json(res, 200, { run: orchestrator.getRun(decodeURIComponent(runGet[1]!)) });
      }

      if (req.method === 'GET' && path === '/v1/capabilities') {
        return json(res, 200, await capabilities());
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
          const { state, changed } = killSwitch.engage(actor, reason);
          const cancelledRuns = orchestrator.cancelAll({ by: by?.principalId ?? 'admin-token', reason: `kill switch: ${reason}` });
          let auditError: string | undefined;
          try {
            record({ action: 'kill-switch.engaged', outcome: 'accepted', actor, subject: 'kill-switch', correlationId, detail: { reason, changed, generation: state.generation, cancelledRuns } });
          } catch (error) {
            // Stopping is never undone because the log could not be written; the failure is reported.
            auditError = (error as Error).message;
          }
          const runner = await signalRunner(true, reason);
          return json(res, 200, { killSwitch: state, cancelledRuns, runner, ...(auditError ? { auditError } : {}) });
        }
        let by: RunInitiator | undefined;
        if (options.coreIdentity) {
          by = await authorize(req, 'tools.approve', { action: 'kill-switch.refused', subject: 'kill-switch', correlationId });
        }
        const actor = actorOf(role, by);
        const { state, changed } = killSwitch.release(actor, reason);
        record({ action: 'kill-switch.released', outcome: 'accepted', actor, subject: 'kill-switch', correlationId, detail: { reason, changed, generation: state.generation } });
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
        try {
          const approval = approvals.request({
            planId: plan.id,
            inputsDigest: inputsDigestOf(orchestrator.planInputs(plan.id)),
            bindings: orchestrator.approvalBindings(plan.id),
            requester,
            ttlMs: body.ttlMs === undefined ? approvalTtl : (body.ttlMs as number),
          });
          record({ action: 'approval.requested', outcome: 'accepted', actor: actorOf(role, requester), subject: approval.id, correlationId, detail: { planId: plan.id, bindings: approval.bindings, expiresAt: approval.expiresAt, inputsDigest: approval.inputsDigest } });
          return json(res, 201, { approval });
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
        try {
          const approval = approvals.decide(id, { approver, decision: body.decision, reason: typeof body.reason === 'string' ? body.reason : '' });
          record({ action, outcome: 'accepted', actor: actorOf(role, approver), subject: id, correlationId, detail: { planId: approval.planId, reason: approval.reason, requestedBy: approval.requestedBy.principalId } });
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
              : 400;
      return json(res, status, { error: known.code ?? 'bad_request', message: known.message });
    }
  });

  return { server, ledger, registry, orchestrator, options, audit, approvals, killSwitch, initialRunnerSignal };
}

const isMain = process.argv[1]?.endsWith('server.ts') || process.argv[1]?.endsWith('server.js');
if (isMain) {
  const port = Number(process.env.PORT ?? 8095);
  if (!process.env.TOOL_PLANE_TOKEN) {
    process.stderr.write('TOOL_PLANE_TOKEN is required\n');
    process.exit(1);
  }
  const production = process.env.NODE_ENV === 'production';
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
    plane = createToolPlane({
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
