/**
 * Runner HTTP surface.
 *
 * The control plane's `remoteExecutor` posts to `<runnerUrl>/v1/execute`.
 * This server is that endpoint for the local runner: authenticated with its
 * own token (separate from the control plane's), bounded in request size, and
 * with no command input from the caller at all.
 *
 * The token is compared in constant time; an unset token refuses to start,
 * because a runner reachable without a credential is an unauthenticated
 * remote code execution surface.
 *
 * Control endpoints (same token):
 *  - `POST /v1/runs/:runId/cancel` aborts that run's execution (the executor
 *    kills the child / destroys the microVM through its AbortSignal);
 *  - `POST /v1/kill-switch` `{engaged, reason}` latches the runner: every live
 *    execution is aborted at once and `/v1/execute` answers 423 until the
 *    latch is released. The latch is the runner's own, so a control plane
 *    that is down or compromised cannot keep it running past an engage; it is
 *    in memory, and the control plane re-sends its persisted state on start;
 *  - `GET /v1/capabilities` reports what this runner would enforce per tier.
 */

import { createHash, timingSafeEqual } from 'node:crypto';
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import type { IsolationProfile, ToolManifest, ToolRecord } from '../contracts.js';
import type { Executor, RunnerCapabilities } from '../orchestrator.js';
import { isLoopbackHost } from './client.js';

/**
 * Listen address of a runner entry point (`RUNNER_HOST`, `RUNNER_PORT`).
 *
 * The runner serves plain HTTP and takes a bearer token on every call. The
 * default is 127.0.0.1. In production a non-loopback host is refused: the
 * token would arrive in clear text from another machine, and since #43 the
 * production client refuses such a URL anyway. A cross-host runner puts a TLS
 * terminator on its own host in front of a loopback bind. Development may
 * bind anything (unchanged). A port outside 0..65535 is refused.
 */
export function runnerListenAddress(env: NodeJS.ProcessEnv, defaultPort: number, production: boolean): { host: string; port: number } {
  const raw = env.RUNNER_HOST ?? '127.0.0.1';
  if (production && !isLoopbackHost(raw)) {
    throw new Error(`production: RUNNER_HOST ${raw || '(empty)'} is not loopback: the runner serves plain HTTP, so its bearer token would cross the network in clear text; bind loopback behind a TLS terminator on this host`);
  }
  const host = raw.replace(/^\[|\]$/g, '');
  const portRaw = env.RUNNER_PORT ?? String(defaultPort);
  const port = /^\d{1,5}$/.test(portRaw) ? Number(portRaw) : NaN;
  if (!Number.isInteger(port) || port < 0 || port > 65535) throw new Error(`RUNNER_PORT must be an integer in 0..65535, got ${JSON.stringify(portRaw)}`);
  return { host, port };
}

export interface RunnerServerOptions {
  token: string;
  executor: Executor;
  maxBodyBytes?: number;
  /** Upper bound on a requested timeout; a larger request is refused, not clamped. Default 300000. */
  maxTimeoutMs?: number;
  /** Per-tier capability report for `GET /v1/capabilities`; the kill switch field is filled in here. */
  capabilities?: () => Promise<Omit<RunnerCapabilities, 'killSwitch'>> | Omit<RunnerCapabilities, 'killSwitch'>;
  /** Called after the latch changes (e.g. forward to a VM runner, `killAll` the VMM). Errors are reported, not swallowed. */
  onKillSwitch?: (engaged: boolean, reason: string) => Promise<void> | void;
}

const RUN_ID = /^[A-Za-z0-9._:-]{1,128}$/;

function sameToken(given: string | undefined, expected: string): boolean {
  if (!given) return false;
  const a = createHash('sha256').update(given).digest();
  const b = createHash('sha256').update(expected).digest();
  return timingSafeEqual(a, b);
}

/** Core's correlation id rule: letters, digits and `. _ : -`, at most 128 characters, sent once. */
export function correlationIdOf(value: string | string[] | undefined): string | undefined {
  if (typeof value !== 'string') return undefined;
  return /^[A-Za-z0-9._:-]{1,128}$/.test(value) ? value : undefined;
}

/** A JSON object (not `null`, not an array, not a scalar). */
function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function send(res: ServerResponse, status: number, body: unknown): void {
  const payload = JSON.stringify(body);
  res.writeHead(status, { 'content-type': 'application/json; charset=utf-8', 'content-length': Buffer.byteLength(payload) });
  res.end(payload);
}

async function readJson(req: IncomingMessage, limit: number): Promise<unknown> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of req) {
    size += (chunk as Buffer).length;
    if (size > limit) throw Object.assign(new Error('request body too large'), { code: 'PAYLOAD_TOO_LARGE' });
    chunks.push(chunk as Buffer);
  }
  const raw = Buffer.concat(chunks).toString('utf8');
  return raw ? JSON.parse(raw) : {};
}

export function createRunnerServer(options: RunnerServerOptions) {
  if (!options.token || options.token.length < 16) {
    throw new Error('runner token must be set and at least 16 characters');
  }
  const limit = options.maxBodyBytes ?? 256 * 1024;
  const maxTimeoutMs = options.maxTimeoutMs ?? 300_000;

  const active = new Map<string, AbortController>();
  const latch: { engaged: boolean; reason: string | null } = { engaged: false, reason: null };

  const handle = async (req: IncomingMessage, res: ServerResponse): Promise<void> => {
    const path = (req.url ?? '/').split('?')[0]!;
    if (req.method === 'GET' && path === '/healthz') {
      return send(res, 200, { ok: true });
    }
    const cancelMatch = /^\/v1\/runs\/([^/]+)\/cancel$/.exec(path);
    const known =
      (req.method === 'POST' && path === '/v1/execute') ||
      (req.method === 'GET' && path === '/v1/capabilities') ||
      (req.method === 'POST' && path === '/v1/kill-switch') ||
      (req.method === 'POST' && cancelMatch !== null);
    if (!known) {
      return send(res, 404, { error: 'not_found' });
    }
    const auth = req.headers.authorization;
    const given = auth?.startsWith('Bearer ') ? auth.slice(7) : undefined;
    if (!sameToken(given, options.token)) {
      res.setHeader('www-authenticate', 'Bearer');
      return send(res, 401, { error: 'unauthorized' });
    }

    if (req.method === 'GET' && path === '/v1/capabilities') {
      if (!options.capabilities) return send(res, 501, { error: 'capabilities_not_reported' });
      try {
        const caps = await options.capabilities();
        return send(res, 200, { ...caps, killSwitch: { ...latch } });
      } catch (error) {
        return send(res, 500, { error: 'capabilities_failed', message: (error as Error).message });
      }
    }

    if (req.method !== 'GET' && !/^application\/json\b/i.test(req.headers['content-type'] ?? '')) {
      return send(res, 415, { error: 'unsupported_media_type' });
    }

    if (cancelMatch) {
      let runId: string;
      try {
        runId = decodeURIComponent(cancelMatch[1]!);
      } catch {
        // A malformed escape (`%E0%A4%A`) used to throw out of this async
        // handler as an unhandled rejection and kill the runner process.
        return send(res, 400, { error: 'invalid_request', message: 'invalid run id' });
      }
      if (!RUN_ID.test(runId)) return send(res, 400, { error: 'invalid_request', message: 'invalid run id' });
      const controller = active.get(runId);
      if (controller) controller.abort();
      return send(res, 202, { runId, cancelled: Boolean(controller) });
    }

    if (path === '/v1/kill-switch') {
      let request: { engaged?: unknown; reason?: unknown };
      try {
        request = (await readJson(req, 4096)) as typeof request;
      } catch {
        return send(res, 400, { error: 'invalid_json' });
      }
      // `null`, an array or a scalar is valid JSON but not a request object;
      // reading `.engaged` off `null` used to throw out of this handler.
      if (!isObject(request)) return send(res, 400, { error: 'invalid_request', message: 'body must be a JSON object' });
      if (typeof request.engaged !== 'boolean' || typeof request.reason !== 'string' || request.reason.length === 0 || request.reason.length > 1000) {
        return send(res, 400, { error: 'invalid_request', message: 'engaged (boolean) and reason (1-1000 chars) are required' });
      }
      latch.engaged = request.engaged;
      latch.reason = request.engaged ? request.reason : null;
      const aborted = request.engaged ? [...active.keys()] : [];
      for (const id of aborted) active.get(id)?.abort();
      let hook: string | null = null;
      try {
        await options.onKillSwitch?.(request.engaged, request.reason);
      } catch (error) {
        hook = (error as Error).message;
      }
      return send(res, hook ? 502 : 200, { engaged: latch.engaged, aborted, ...(hook ? { error: 'kill_switch_forward_failed', message: hook } : {}) });
    }

    if (latch.engaged) {
      return send(res, 423, { ok: false, detail: `runner kill switch engaged (${latch.reason}); not executed`, measuredDigest: '', durationMs: 0 });
    }
    let body: {
      runId?: string;
      toolId?: string;
      capability?: string;
      input?: unknown;
      isolation?: IsolationProfile;
      timeoutMs?: number;
      expectedDigest?: string;
    };
    try {
      body = (await readJson(req, limit)) as typeof body;
    } catch (error) {
      const code = (error as { code?: string }).code === 'PAYLOAD_TOO_LARGE' ? 413 : 400;
      return send(res, code, { error: code === 413 ? 'payload_too_large' : 'invalid_json' });
    }
    if (!isObject(body)) return send(res, 400, { error: 'invalid_request', message: 'body must be a JSON object' });
    if (!body.toolId || !body.capability || typeof body.runId !== 'string' || !RUN_ID.test(body.runId)) {
      return send(res, 400, { error: 'invalid_request', message: 'runId, toolId and capability are required' });
    }
    // The runner never trusts the caller's isolation profile for anything it
    // enforces; it is passed through only because a real sandboxed runner
    // needs the requested limits to create the sandbox.
    if (!body.isolation || typeof body.isolation !== 'object') {
      return send(res, 400, { error: 'invalid_request', message: 'isolation profile is required' });
    }
    if (typeof body.timeoutMs !== 'number' || !Number.isFinite(body.timeoutMs) || body.timeoutMs <= 0) {
      return send(res, 400, { error: 'invalid_request', message: 'timeoutMs is required' });
    }
    if (body.timeoutMs > maxTimeoutMs) {
      return send(res, 400, { error: 'invalid_request', message: `timeoutMs exceeds the runner limit of ${maxTimeoutMs}` });
    }
    if (typeof body.expectedDigest !== 'string' || !/^sha256:[0-9a-f]{64}$/.test(body.expectedDigest)) {
      return send(res, 400, { error: 'invalid_request', message: 'expectedDigest (sha256:<64 hex>) is required' });
    }

    // A caller that goes away cancels the run: the child is killed instead of
    // running on for a result nobody will read.
    if (active.has(body.runId)) {
      return send(res, 409, { ok: false, detail: `run ${body.runId} is already executing on this runner; not executed`, measuredDigest: '', durationMs: 0 });
    }
    const controller = new AbortController();
    active.set(body.runId, controller);
    const runId = body.runId;
    res.on('close', () => {
      if (!res.writableFinished) controller.abort();
    });
    try {
      const result = await options.executor.execute({
        runId: body.runId,
        // Only the id matters to the command lookup; the control plane owns
        // the manifest and performs every contract/digest check.
        tool: { manifest: { id: body.toolId, source: { digest: body.expectedDigest } } as ToolManifest, state: 'available', evidenceIds: [], history: [] } as ToolRecord,
        isolation: body.isolation,
        capability: body.capability,
        input: body.input,
        timeoutMs: body.timeoutMs,
        signal: controller.signal,
        correlationId: correlationIdOf(req.headers['x-correlation-id']),
      });
      return send(res, 200, result);
    } catch (error) {
      return send(res, 500, { ok: false, detail: (error as Error).message, measuredDigest: '', durationMs: 0 });
    } finally {
      if (active.get(runId) === controller) active.delete(runId);
    }
  };

  // Last line of defence: the handler is async, so anything it throws would
  // otherwise be an unhandled rejection, which terminates the runner and,
  // with it, every run (`--die-with-parent`). Answer 500 instead and keep
  // serving; if a reply was already started, drop only this connection.
  const server = createServer((req, res) => {
    handle(req, res).catch((error: unknown) => {
      process.stderr.write(`${JSON.stringify({ msg: 'runner request handler failed', error: (error as Error)?.message ?? String(error) })}\n`);
      try {
        if (res.headersSent) res.destroy();
        else send(res, 500, { error: 'internal_error' });
      } catch {
        res.destroy();
      }
    });
  });

  return { server, killSwitch: () => ({ ...latch }), activeRuns: () => [...active.keys()] };
}
