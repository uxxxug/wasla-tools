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
 *    execution evidence record.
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
import {
  IdentityUnavailable,
  authorizationGap,
  coreIdentityVerifier,
  initiatorOf,
  sessionCredentialOf,
  type CoreIdentityVerifier,
  type CoreRole,
  type RunAuthorization,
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
  /** Core permission / roles a principal needs to start a run. */
  runAuthorization?: RunAuthorization;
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

  const ledger = new EvidenceLedger({ records: snapshot?.evidence ?? [], onChange });
  const registry = new ToolRegistry(ledger, { operators: options.operators ?? [], onChange });
  if (snapshot) registry.restore(snapshot.records);

  persist = () => {
    if (!store) return;
    const state: Omit<PlaneSnapshot, 'version' | 'savedAt'> = {
      evidence: ledger.snapshot(),
      records: registry.list(),
    };
    store.save(state);
  };

  const production = options.production ?? process.env.NODE_ENV === 'production';
  if (production && !options.coreIdentity) {
    throw new Error('production requires a Core identity verifier (CORE_URL): runs must be bound to a Core principal');
  }
  const runAuthorization = options.runAuthorization ?? {};
  const orchestrator = new Orchestrator({
    registry,
    ledger,
    executor: remoteExecutor(options),
    ...(production ? { requireEnforcement: { production: true } } : {}),
  });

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
        const record = registry.register(manifest);
        return json(res, 201, { id: record.manifest.id, state: record.state, installPlan: plan, isolation: profile });
      }

      const transition = /^\/v1\/tools\/([^/]+)\/transition$/.exec(path);
      if (req.method === 'POST' && transition) {
        const body = (await readBody(req, maxBody)) as { to: string; evidenceId: string; actor: string };
        const record = registry.transition({
          id: decodeURIComponent(transition[1]!),
          to: body.to as never,
          evidenceId: body.evidenceId,
          actor: body.actor,
        });
        return json(res, 200, { id: record.manifest.id, state: record.state });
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
        const record = ledger.append(body);
        return json(res, 201, { id: record.id, hash: record.hash, phase: record.phase });
      }

      if (req.method === 'POST' && path === '/v1/plans') {
        const task = (await readBody(req, maxBody)) as TaskSpec;
        const plan = orchestrator.plan(task);
        return json(res, 201, { plan });
      }

      const runStart = /^\/v1\/plans\/([^/]+)\/runs$/.exec(path);
      if (req.method === 'POST' && runStart) {
        const rawCorrelation = req.headers['x-correlation-id'];
        const correlationId = rawCorrelation === undefined ? randomUUID() : correlationIdOf(rawCorrelation);
        if (!correlationId) {
          throw new HttpError('x-correlation-id must match ^[A-Za-z0-9._:-]{1,128}$ and be sent once', 400, 'INVALID_CORRELATION_ID');
        }
        res.setHeader('x-correlation-id', correlationId);
        let initiator;
        if (options.coreIdentity) {
          const credential = sessionCredentialOf(req.headers[CORE_SESSION_HEADER]);
          if (!credential) {
            throw new HttpError(`starting a run needs the caller's Core session in ${CORE_SESSION_HEADER}`, 401, 'CORE_SESSION_REQUIRED');
          }
          let principal;
          try {
            principal = await options.coreIdentity(credential, { correlationId });
          } catch (error) {
            if (error instanceof IdentityUnavailable) throw new HttpError(error.message, 503, error.code, { 'retry-after': '5' });
            throw error;
          }
          if (!principal) throw new HttpError('Core did not accept the session', 401, 'CORE_SESSION_REJECTED');
          const gap = authorizationGap(principal, runAuthorization);
          if (gap) throw new HttpError(gap, 403, 'CORE_PERMISSION_MISSING');
          initiator = initiatorOf(principal, nowIso());
        }
        const plan = orchestrator.getPlan(decodeURIComponent(runStart[1]!));
        const run = await orchestrator.run(plan, { correlationId, ...(initiator ? { initiator } : {}) });
        return json(res, run.status === 'verified' ? 200 : 409, { run });
      }

      const runGet = /^\/v1\/runs\/([^/]+)$/.exec(path);
      if (req.method === 'GET' && runGet) {
        return json(res, 200, { run: orchestrator.getRun(decodeURIComponent(runGet[1]!)) });
      }

      return json(res, 404, { error: 'not_found', path });
    } catch (error) {
      if (error instanceof HttpError) {
        for (const [name, value] of Object.entries(error.headers)) res.setHeader(name, value);
        return json(res, error.status, { error: error.code, message: error.message });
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

  return { server, ledger, registry, orchestrator, options };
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
  const { server } = createToolPlane({
    production,
    ...(coreUrl ? { coreIdentity: coreIdentityVerifier({ baseUrl: coreUrl, ...(timeout !== undefined ? { timeoutMs: timeout } : {}) }) } : {}),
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
  server.listen(port, '127.0.0.1', () => {
    process.stdout.write(`tool-plane listening on http://127.0.0.1:${port}\n`);
  });
}

export { randomUUID };
