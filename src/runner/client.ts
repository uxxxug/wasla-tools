/**
 * HTTP client for a runner's `/v1/execute` endpoint (`http.ts`).
 *
 * Used by the control plane to reach its runner, and by the tier router
 * (`tiered.ts`) to reach a VM runner host for `critical` tools. The client
 * forwards the run's correlation id and passes back the runner's measured
 * facts and enforcement attestation unchanged; it never upgrades a failure.
 */

import type { ExecutorResult, Executor } from '../orchestrator.js';

export interface RunnerClientOptions {
  url: string;
  token?: string;
  /** Fallback detail when no URL is configured. */
  unconfigured?: string;
}

export function runnerClient(options: RunnerClientOptions): Executor {
  return {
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
