/**
 * Tier router: sends each run to a runner whose boundary meets the tool's
 * risk tier (`tiers.ts`), and refuses when none does.
 *
 * - `critical` goes to the VM runner, or is refused with
 *   "critical-risk tools require a VM runner" when none is configured. It is
 *   never sent to the namespace sandbox and never to an unsandboxed runner.
 * - every other tier goes to the namespace sandbox runner.
 * - the result's attestation is checked against the requirement; a runner
 *   that reports a weaker boundary than required has its result discarded
 *   (`ok: false`), so a misconfigured host cannot produce a verified run.
 */

import type { Executor, ExecutorResult } from '../orchestrator.js';
import { enforcementGaps } from './tiers.js';

export interface TieredExecutorOptions {
  sandbox: Executor;
  vm?: Executor;
  production?: boolean;
}

export function createTieredExecutor(options: TieredExecutorOptions): Executor {
  return {
    async execute(request): Promise<ExecutorResult> {
      const target = request.isolation?.risk === 'critical' ? options.vm : options.sandbox;
      if (!target) {
        return { ok: false, detail: 'isolation not enforceable: critical-risk tools require a VM runner and none is configured; not executed', measuredDigest: '', durationMs: 0 };
      }
      const result = await target.execute(request);
      if (!result.ok) return result;
      const gaps = enforcementGaps(request.isolation, result.enforcement, { production: options.production });
      if (gaps.length > 0) {
        return { ...result, ok: false, output: undefined, detail: `runner enforcement below the ${request.isolation.risk} tier: ${gaps.join('; ')}` };
      }
      return result;
    },
  };
}
