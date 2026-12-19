/**
 * HTTP client for a runner's `/v1/execute` endpoint (`http.ts`).
 *
 * Used by the control plane to reach its runner, and by the tier router
 * (`tiered.ts`) to reach a VM runner host for `critical` tools. The client
 * forwards the run's correlation id and passes back the runner's measured
 * facts and enforcement attestation unchanged; it never upgrades a failure.
 */

import type { ExecutorResult, Executor, RunnerCapabilities } from '../orchestrator.js';

export interface RunnerClientOptions {
  url: string;
  token?: string;
  /** Fallback detail when no URL is configured. */
  unconfigured?: string;
  /** Timeout for control calls (cancel, kill switch, capabilities). Default 3000 ms. */
  controlTimeoutMs?: number;
}

/**
 * Why `url` must not carry a runner bearer token in production; null when it may.
 *
 * The client sends `Authorization: Bearer <token>` on every call. Plain HTTP is
 * accepted only to a loopback host (127.0.0.0/8, ::1, localhost), where the
 * token never leaves the machine; any other host needs https.
 */
/** Loopback host names and literals: 127.0.0.0/8, `::1` (bracketed or not), `localhost`. Anything else is not. */
export function isLoopbackHost(host: string): boolean {
  const h = host.replace(/^\[|\]$/g, '').toLowerCase();
  return h === 'localhost' || h === '::1' || /^127(\.\d{1,3}){3}$/.test(h);
}

export function runnerUrlTransportGap(url: string): string | null {
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    return 'is not a valid URL';
  }
  if (parsed.username || parsed.password) return 'must not embed credentials';
  if (parsed.protocol === 'https:') return null;
  if (parsed.protocol !== 'http:') return `must be http(s), got ${parsed.protocol}`;
  if (isLoopbackHost(parsed.hostname)) return null;
  return `must be https unless the host is loopback (got http://${parsed.host}): the runner token would cross the network in clear text`;
}

const RISKS = ['low', 'medium', 'high', 'critical'] as const;

/** Validates a runner's capability report; anything outside the shape is an error, never a partial answer. */
export function parseRunnerCapabilities(body: unknown): RunnerCapabilities {
  const b = (typeof body === 'object' && body !== null ? body : {}) as Record<string, unknown>;
  const tiers = (typeof b.tiers === 'object' && b.tiers !== null ? b.tiers : null) as Record<string, Record<string, unknown>> | null;
  const kill = (typeof b.killSwitch === 'object' && b.killSwitch !== null ? b.killSwitch : null) as Record<string, unknown> | null;
  if (typeof b.runner !== 'string' || typeof b.production !== 'boolean' || !tiers || !kill || typeof kill.engaged !== 'boolean') {
    throw new Error('runner capabilities do not match the expected shape');
  }
  const out = {} as RunnerCapabilities['tiers'];
  for (const risk of RISKS) {
    const t = tiers[risk];
    if (!t || typeof t.runs !== 'boolean' || !['none', 'namespace-sandbox', 'vm', null].includes(t.boundary as never)) {
      throw new Error(`runner capabilities for ${risk} do not match the expected shape`);
    }
    out[risk] = { runs: t.runs, boundary: t.boundary as RunnerCapabilities['tiers'][typeof risk]['boundary'], ...(typeof t.reason === 'string' ? { reason: t.reason } : {}) };
  }
  return {
    runner: b.runner,
    production: b.production,
    killSwitch: { engaged: kill.engaged, reason: typeof kill.reason === 'string' ? kill.reason : null },
    tiers: out,
    ...(typeof b.details === 'object' && b.details !== null ? { details: b.details as Record<string, unknown> } : {}),
  };
}

/**
 * Every call uses `redirect: 'error'`: the configured URL is the only place a
 * request goes. A followed 307/308 would re-send the execute body to any URL
 * (plain http included, past `runnerUrlTransportGap`) and take that server's
 * answer as the runner's result, kill-switch acknowledgement or capability
 * report. Same rule as the Core identity client and the S3 evidence store.
 */
export function runnerClient(options: RunnerClientOptions): Required<Executor> {
  const controlTimeout = options.controlTimeoutMs ?? 3000;
  const headers = {
    'content-type': 'application/json',
    ...(options.token ? { authorization: `Bearer ${options.token}` } : {}),
  };
  return {
    async cancel(runId: string): Promise<boolean> {
      if (!options.url) return false;
      const response = await fetch(`${options.url}/v1/runs/${encodeURIComponent(runId)}/cancel`, {
        method: 'POST',
        headers,
        body: '{}',
        signal: AbortSignal.timeout(controlTimeout),
        redirect: 'error',
      });
      const body = (await response.json().catch(() => ({}))) as { cancelled?: unknown };
      return response.status === 202 && body.cancelled === true;
    },
    async killSwitch(engaged: boolean, reason: string): Promise<void> {
      if (!options.url) throw new Error(options.unconfigured ?? 'no runner configured');
      const response = await fetch(`${options.url}/v1/kill-switch`, {
        method: 'POST',
        headers,
        body: JSON.stringify({ engaged, reason }),
        signal: AbortSignal.timeout(controlTimeout),
        redirect: 'error',
      });
      const body = (await response.json().catch(() => ({}))) as { engaged?: unknown; message?: unknown };
      if (response.status !== 200 || body.engaged !== engaged) {
        throw new Error(`runner kill switch answered ${response.status}${typeof body.message === 'string' ? `: ${body.message}` : ''}`);
      }
    },
    async capabilities(): Promise<RunnerCapabilities> {
      if (!options.url) throw new Error(options.unconfigured ?? 'no runner configured');
      const response = await fetch(`${options.url}/v1/capabilities`, {
        method: 'GET',
        headers: options.token ? { authorization: `Bearer ${options.token}` } : {},
        signal: AbortSignal.timeout(controlTimeout),
        redirect: 'error',
      });
      if (response.status !== 200) {
        await response.body?.cancel();
        throw new Error(`runner capabilities answered ${response.status}`);
      }
      return parseRunnerCapabilities(await response.json());
    },
    async execute({ runId, tool, isolation, capability, input, timeoutMs, signal, correlationId }): Promise<ExecutorResult> {
      const started = Date.now();
      if (!options.url) {
        return { ok: false, detail: options.unconfigured ?? 'no runner configured', measuredDigest: '', durationMs: 0 };
      }
      let response: Response;
      try {
        response = await fetch(`${options.url}/v1/execute`, {
          method: 'POST',
          headers: {
            'content-type': 'application/json',
            ...(options.token ? { authorization: `Bearer ${options.token}` } : {}),
            ...(correlationId ? { 'x-correlation-id': correlationId } : {}),
          },
          body: JSON.stringify({
            runId,
            toolId: tool.manifest.id,
            capability,
            input,
            isolation,
            timeoutMs,
            expectedDigest: tool.manifest.source.digest,
          }),
          signal,
          redirect: 'error',
        });
      } catch (error) {
        if (signal.aborted) throw error;
        return { ok: false, detail: `runner unreachable: ${(error as Error).message}`, measuredDigest: '', durationMs: Date.now() - started };
      }
      const body = (await response.json().catch(() => ({}))) as Partial<ExecutorResult>;
      return {
        ok: response.ok && body.ok === true,
        output: body.output,
        detail: body.detail ?? `runner answered ${response.status}`,
        measuredDigest: body.measuredDigest ?? '',
        durationMs: Date.now() - started,
        ...(body.enforcement ? { enforcement: body.enforcement } : {}),
        ...(body.facts ? { facts: body.facts } : {}),
      };
    },
  };
}
