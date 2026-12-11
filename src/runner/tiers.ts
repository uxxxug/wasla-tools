/**
 * Required isolation per risk tier, and the check that a run met it.
 *
 * `policy.ts` derives a risk tier from measured facts. This module turns the
 * tier into the isolation a runner MUST enforce before the tool may start,
 * and gives both sides one function to compare a runner's attested
 * enforcement with that requirement:
 *
 * | Tier | Boundary | seccomp | cgroup v2 limits | network |
 * | --- | --- | --- | --- | --- |
 * | low | namespace sandbox | required | required in production; accounted where available otherwise | none, or allowlist via proxy |
 * | medium | namespace sandbox | required | required | none, or allowlist via proxy |
 * | high | namespace sandbox | required | required | none, or allowlist via proxy; host network never |
 * | critical | VM / microVM | required | required | none, or allowlist via proxy; host network never |
 *
 * A runner that cannot meet the requirement refuses; there is no fallback to
 * a weaker boundary. `critical` tools are refused by every runner in this
 * repository until a VM runner (docs/INFRA_REQUIREMENTS.md) is configured.
 */

import type { IsolationProfile, RiskClass } from '../contracts.js';

export type IsolationLevel = 'none' | 'namespace-sandbox' | 'vm';

const LEVEL_ORDER: IsolationLevel[] = ['none', 'namespace-sandbox', 'vm'];

export interface TierRequirement {
  level: IsolationLevel;
  seccomp: boolean;
  cgroup: boolean;
  hostNetwork: boolean;
}

export const TIER_REQUIREMENTS: Readonly<Record<RiskClass, Readonly<TierRequirement>>> = Object.freeze({
  low: Object.freeze({ level: 'namespace-sandbox', seccomp: true, cgroup: false, hostNetwork: false }),
  medium: Object.freeze({ level: 'namespace-sandbox', seccomp: true, cgroup: true, hostNetwork: false }),
  high: Object.freeze({ level: 'namespace-sandbox', seccomp: true, cgroup: true, hostNetwork: false }),
  critical: Object.freeze({ level: 'vm', seccomp: true, cgroup: true, hostNetwork: false }),
});

/** Production makes cgroup limits mandatory for every tier. */
export function requirementFor(risk: RiskClass, opts: { production?: boolean } = {}): TierRequirement {
  const base = TIER_REQUIREMENTS[risk];
  if (!base) throw new Error(`unknown risk tier ${String(risk)}`);
  return { ...base, cgroup: base.cgroup || Boolean(opts.production) };
}

/** What a runner attests it enforced for one execution. Returned with every result. */
export interface Enforcement {
  runner: string;
  level: IsolationLevel;
  /** `sha256:` of the loaded seccomp program, or null when none. */
  seccomp: string | null;
  cgroup: boolean;
  /** cgroup io.max limits applied to the run's disks; absent from runners that predate them. */
  io?: boolean;
  network: 'none' | 'egress-proxy' | 'host';
}

export const UNISOLATED: Enforcement = Object.freeze({ runner: 'local-unisolated', level: 'none', seccomp: null, cgroup: false, network: 'host' }) as Enforcement;

/** Reasons the attested enforcement falls short of what the profile's tier requires. Empty means it is met. */
export function enforcementGaps(profile: IsolationProfile, enforcement: Enforcement | undefined, opts: { production?: boolean } = {}): string[] {
  const required = requirementFor(profile.risk, opts);
  if (!enforcement) return [`runner attested no enforcement; ${profile.risk} requires ${required.level}`];
  const gaps: string[] = [];
  if (LEVEL_ORDER.indexOf(enforcement.level) < LEVEL_ORDER.indexOf(required.level)) {
    gaps.push(`${profile.risk} requires a ${required.level} boundary; runner provided ${enforcement.level}`);
  }
  if (required.seccomp && !enforcement.seccomp) gaps.push(`${profile.risk} requires a seccomp profile`);
  if (required.cgroup && !enforcement.cgroup) gaps.push(`${profile.risk} requires cgroup v2 resource limits`);
  if (profile.network === 'none' && enforcement.network !== 'none') gaps.push(`profile has no network; runner provided ${enforcement.network}`);
  if (profile.network === 'egress-allowlist' && !['none', 'egress-proxy'].includes(enforcement.network)) {
    gaps.push(`profile allows egress only via allowlist; runner provided ${enforcement.network}`);
  }
  if (enforcement.network === 'host' && !required.hostNetwork) gaps.push(`${profile.risk} never permits host network`);
  return gaps;
}
