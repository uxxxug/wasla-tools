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
 */

import { createHash, timingSafeEqual } from 'node:crypto';
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import type { IsolationProfile, ToolManifest, ToolRecord } from '../contracts.js';
import type { Executor } from '../orchestrator.js';

export interface RunnerServerOptions {
  token: string;
  executor: Executor;
  maxBodyBytes?: number;
  /** Upper bound on a requested timeout; a larger request is refused, not clamped. Default 300000. */
  maxTimeoutMs?: number;
}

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

  const server = createServer(async (req, res) => {
    if (req.method === 'GET' && req.url === '/healthz') {
      return send(res, 200, { ok: true });
    }
    if (req.method !== 'POST' || req.url !== '/v1/execute') {
      return send(res, 404, { error: 'not_found' });
    }
    const auth = req.headers.authorization;
    const given = auth?.startsWith('Bearer ') ? auth.slice(7) : undefined;
    if (!sameToken(given, options.token)) {
      res.setHeader('www-authenticate', 'Bearer');
      return send(res, 401, { error: 'unauthorized' });
    }
    if (!/^application\/json\b/i.test(req.headers['content-type'] ?? '')) {
      return send(res, 415, { error: 'unsupported_media_type' });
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
    if (!body.toolId || !body.capability || typeof body.runId !== 'string') {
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
    const controller = new AbortController();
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
    }
  });

  return { server };
}
