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

import type { Executor, ExecutorResult, RunnerCapabilities } from '../orchestrator.js';
import { enforcementGaps } from './tiers.js';

export interface TieredExecutorOptions {
  sandbox: Executor;
  vm?: Executor;
  production?: boolean;
}

type Capable = { capabilities?(): Promise<Omit<RunnerCapabilities, 'killSwitch'> | RunnerCapabilities> };

export function createTieredExecutor(options: TieredExecutorOptions): Executor & { capabilities(): Promise<Omit<RunnerCapabilities, 'killSwitch'>> } {
  return {
    /**
     * low/medium/high from the sandbox, critical from the VM runner — the
     * same routing `execute` applies. A VM runner that cannot be asked is
     * reported as not running critical tools, never as running them.
     */
    async capabilities(): Promise<Omit<RunnerCapabilities, 'killSwitch'>> {
      const sandbox = (options.sandbox as Capable).capabilities;
      const base = sandbox
        ? await sandbox.call(options.sandbox)
        : {
            runner: 'sandbox',
            production: Boolean(options.production),
            tiers: {
              low: { runs: false, boundary: null, reason: 'sandbox reports no capabilities' },
              medium: { runs: false, boundary: null, reason: 'sandbox reports no capabilities' },
              high: { runs: false, boundary: null, reason: 'sandbox reports no capabilities' },
              critical: { runs: false, boundary: null, reason: 'sandbox reports no capabilities' },
            },
          } as Omit<RunnerCapabilities, 'killSwitch'>;
      let critical: RunnerCapabilities['tiers']['critical'];
      let vmDetail: Record<string, unknown> = { configured: Boolean(options.vm) };
      if (!options.vm) critical = { runs: false, boundary: null, reason: 'critical-risk tools require a VM runner and none is configured' };
      else {
        const vm = (options.vm as Capable).capabilities;
        try {
          if (!vm) throw new Error('vm runner reports no capabilities');
          const caps = await vm.call(options.vm);
          const tier = caps.tiers.critical;
          critical = tier.runs && tier.boundary === 'vm' ? tier : { runs: false, boundary: null, reason: tier.reason ?? 'vm runner does not run critical tools in a VM' };
          vmDetail = { configured: true, runner: caps.runner, ...('killSwitch' in caps ? { killSwitch: caps.killSwitch } : {}) };
        } catch (error) {
          critical = { runs: false, boundary: null, reason: `vm runner unreachable: ${(error as Error).message}` };
        }
      }
      return { ...base, runner: `tiered(${base.runner})`, tiers: { ...base.tiers, critical }, details: { ...(base.details ?? {}), vm: vmDetail } };
    },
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
