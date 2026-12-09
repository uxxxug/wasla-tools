/**
 * Tool Plane HTTP surface.
 *
 * Read/plan endpoints plus the two writes a runner needs: report evidence and
 * register a manifest. Execution itself is refused unless a runner endpoint is
 * configured — the control plane does not execute tools, and it does not
 * pretend to.
 */

import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import { randomUUID } from 'node:crypto';
import type { TaskSpec, ToolManifest } from './contracts.js';
import { EvidenceLedger } from './evidence.js';
import { ToolRegistry } from './registry.js';
import { Orchestrator, type Executor } from './orchestrator.js';
import { isolationProfile } from './policy.js';
import { planInstall, supportedKinds } from './adapters/index.js';

export interface ServerOptions {
  /** e.g. `http://127.0.0.1:9100` — a runner that accepts one tool invocation. */
  runnerUrl?: string;
  /** Bearer token the runner expects. Never logged. */
  runnerToken?: string;
  now?: () => Date;
}

function json(res: ServerResponse, status: number, body: unknown): void {
  const payload = JSON.stringify(body);
  res.writeHead(status, { 'content-type': 'application/json; charset=utf-8', 'content-length': Buffer.byteLength(payload) });
  res.end(payload);
}

async function readBody(req: IncomingMessage): Promise<unknown> {
  const chunks: Buffer[] = [];
  for await (const chunk of req) chunks.push(chunk as Buffer);
  const raw = Buffer.concat(chunks).toString('utf8');
  if (!raw) return {};
  try {
    return JSON.parse(raw);
  } catch {
    throw new Error('body is not valid JSON');
  }
}

/** Executor that forwards to an isolated runner and requires a digest back. */
function remoteExecutor(options: ServerOptions): Executor {
  return {
    async execute({ runId, tool, isolation, capability, input, timeoutMs, signal }) {
      const started = Date.now();
      if (!options.runnerUrl) {
        return {
          ok: false,
          detail: 'no runner configured: the control plane cannot execute a tool by itself',
          measuredDigest: '',
          durationMs: 0,
        };
      }
      const response = await fetch(`${options.runnerUrl}/v1/execute`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          ...(options.runnerToken ? { authorization: `Bearer ${options.runnerToken}` } : {}),
        },
        body: JSON.stringify({ runId, toolId: tool.manifest.id, capability, input, isolation, timeoutMs }),
        signal,
      });
      const body = (await response.json().catch(() => ({}))) as {
        ok?: boolean;
        output?: unknown;
        detail?: string;
        measuredDigest?: string;
      };
      return {
        ok: response.ok && body.ok === true,
        output: body.output,
        detail: body.detail ?? `runner answered ${response.status}`,
        measuredDigest: body.measuredDigest ?? '',
        durationMs: Date.now() - started,
      };
    },
  };
}

export function createToolPlane(options: ServerOptions = {}) {
  const ledger = new EvidenceLedger();
  const registry = new ToolRegistry(ledger);
  const orchestrator = new Orchestrator({ registry, ledger, executor: remoteExecutor(options) });
  const now = () => (options.now ?? (() => new Date()))().toISOString();

  const server = createServer(async (req, res) => {
    const url = new URL(req.url ?? '/', 'http://localhost');
    const path = url.pathname;
    try {
      if (req.method === 'GET' && path === '/healthz') {
        return json(res, 200, { ok: true, at: now(), kinds: supportedKinds() });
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
        const manifest = (await readBody(req)) as ToolManifest;
        const record = registry.register(manifest);
        const plan = planInstall(manifest);
        const profile = isolationProfile({ manifest, scan: record.scan });
        return json(res, 201, { id: record.manifest.id, state: record.state, installPlan: plan, isolation: profile });
      }

      const transition = /^\/v1\/tools\/([^/]+)\/transition$/.exec(path);
      if (req.method === 'POST' && transition) {
        const body = (await readBody(req)) as { to: string; evidenceId: string; actor: string };
        const record = registry.transition({
          id: decodeURIComponent(transition[1]!),
          to: body.to as never,
          evidenceId: body.evidenceId,
          actor: body.actor,
        });
        return json(res, 200, { id: record.manifest.id, state: record.state });
      }

      if (req.method === 'POST' && path === '/v1/evidence') {
        const body = (await readBody(req)) as Parameters<EvidenceLedger['append']>[0];
        const record = ledger.append(body);
        return json(res, 201, { id: record.id, hash: record.hash, phase: record.phase });
      }

      if (req.method === 'POST' && path === '/v1/plans') {
        const task = (await readBody(req)) as TaskSpec;
        const plan = orchestrator.plan(task);
        return json(res, 201, { plan });
      }

      const runStart = /^\/v1\/plans\/([^/]+)\/runs$/.exec(path);
      if (req.method === 'POST' && runStart) {
        const plan = orchestrator.getPlan(decodeURIComponent(runStart[1]!));
        const run = await orchestrator.run(plan);
        return json(res, run.status === 'verified' ? 200 : 409, { run });
      }

      const runGet = /^\/v1\/runs\/([^/]+)$/.exec(path);
      if (req.method === 'GET' && runGet) {
        return json(res, 200, { run: orchestrator.getRun(decodeURIComponent(runGet[1]!)) });
      }

      return json(res, 404, { error: 'not_found', path });
    } catch (error) {
      const known = error as Error & { code?: string };
      const status = known.code === 'UNKNOWN_TOOL' || known.code === 'UNKNOWN_EVIDENCE' ? 404 : 400;
      return json(res, status, { error: known.code ?? 'bad_request', message: known.message });
    }
  });

  return { server, ledger, registry, orchestrator, options };
}

const isMain = process.argv[1]?.endsWith('server.ts') || process.argv[1]?.endsWith('server.js');
if (isMain) {
  const port = Number(process.env.PORT ?? 8095);
  const { server } = createToolPlane({
    runnerUrl: process.env.RUNNER_URL,
    runnerToken: process.env.RUNNER_TOKEN,
  });
  server.listen(port, '127.0.0.1', () => {
    process.stdout.write(`tool-plane listening on http://127.0.0.1:${port}\n`);
  });
}

export { randomUUID };
