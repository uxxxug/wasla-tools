/**
 * Isolation policy.
 *
 * Section 8 of the mandate: accepting an open-source tool must never grant it
 * unbounded access. The profile is derived from measured facts (scan report,
 * declared runtime needs, secret requests) — never chosen by the tool itself.
 */

import type { IsolationProfile, RiskClass, ScanReport, ToolManifest } from './contracts.js';

const RISK_ORDER: RiskClass[] = ['low', 'medium', 'high', 'critical'];

export function maxRisk(a: RiskClass, b: RiskClass): RiskClass {
  return RISK_ORDER.indexOf(a) >= RISK_ORDER.indexOf(b) ? a : b;
}

/** Licence families that may be shipped alongside a proprietary product. */
const PERMISSIVE = new Set([
  'MIT',
  'Apache-2.0',
  'BSD-2-Clause',
  'BSD-3-Clause',
  'ISC',
  'MPL-2.0',
  '0BSD',
  'Unlicense',
]);

/** Copyleft licences that force a licensing decision before distribution. */
const NETWORK_COPYLEFT = new Set(['AGPL-3.0', 'AGPL-3.0-only', 'AGPL-3.0-or-later', 'SSPL-1.0']);

const STRONG_COPYLEFT = new Set(['GPL-2.0', 'GPL-3.0', 'GPL-3.0-only', 'GPL-3.0-or-later']);

export interface PolicyInput {
  manifest: ToolManifest;
  scan?: ScanReport;
  /** True when the tool is only ever run inside a throwaway sandbox. */
  disposableSandbox?: boolean;
}

export function licenseVerdict(spdx: string): { compatible: boolean; reason: string } {
  const normalized = spdx.trim();
  if (PERMISSIVE.has(normalized)) return { compatible: true, reason: `${normalized} is permissive` };
  if (STRONG_COPYLEFT.has(normalized)) {
    return { compatible: false, reason: `${normalized} is strong copyleft: distribution needs a licensing decision` };
  }
  if (NETWORK_COPYLEFT.has(normalized)) {
    return { compatible: false, reason: `${normalized} is network copyleft: serving it triggers obligations` };
  }
  return { compatible: false, reason: `${normalized} is not on the reviewed allow-list` };
}

/**
 * Classifies risk from facts that can be pointed at, and records each reason so
 * a reviewer can challenge the classification rather than guess at it.
 */
export function classifyRisk({ manifest, scan }: PolicyInput): { risk: RiskClass; reasons: string[] } {
  let risk: RiskClass = 'low';
  const reasons: string[] = [];

  if (manifest.runtime.network.length > 0) {
    risk = maxRisk(risk, 'medium');
    reasons.push(`requests outbound network to ${manifest.runtime.network.length} destination(s)`);
  }
  if (manifest.runtime.privileged) {
    risk = maxRisk(risk, 'critical');
    reasons.push('requests privileged execution');
  }
  if (manifest.runtime.writablePaths.length > 0) {
    risk = maxRisk(risk, 'medium');
    reasons.push(`writes ${manifest.runtime.writablePaths.length} path(s)`);
  }
  if (manifest.secrets.length > 0) {
    risk = maxRisk(risk, 'medium');
    reasons.push(`requests ${manifest.secrets.length} secret(s)`);
  }
  if (manifest.secrets.some((secret) => secret.required)) {
    risk = maxRisk(risk, 'high');
    reasons.push('at least one secret is required, not optional');
  }
  if (manifest.capabilities.some((capability) => capability.sideEffects === 'external')) {
    risk = maxRisk(risk, 'high');
    reasons.push('one capability acts on a third party');
  }
  if (manifest.localPatches.length > 0) {
    risk = maxRisk(risk, 'medium');
    reasons.push(`${manifest.localPatches.length} local patch(es) diverge from upstream`);
  }

  if (scan) {
    const licence = licenseVerdict(scan.licenseSpdx);
    if (!licence.compatible) {
      risk = maxRisk(risk, 'high');
      reasons.push(`licence: ${licence.reason}`);
    }
    if (scan.vulnerabilities.critical > 0) {
      risk = maxRisk(risk, 'critical');
      reasons.push(`${scan.vulnerabilities.critical} critical vulnerability(ies)`);
    } else if (scan.vulnerabilities.high > 0) {
      risk = maxRisk(risk, 'high');
      reasons.push(`${scan.vulnerabilities.high} high vulnerability(ies)`);
    }
    if (scan.unpinnedDependencies.length > 0) {
      risk = maxRisk(risk, 'medium');
      reasons.push(`${scan.unpinnedDependencies.length} unpinned dependency(ies)`);
    }
  } else {
    risk = maxRisk(risk, 'medium');
    reasons.push('no scan report: unverified source');
  }

  if (reasons.length === 0) reasons.push('no network, no secrets, no writes, no local patches');
  return { risk, reasons };
}

/**
 * Derives the least-privilege profile. The tool's requested resources are
 * clamped to a hard ceiling; a request above the ceiling is refused rather than
 * granted.
 */
export function isolationProfile(input: PolicyInput): IsolationProfile {
  const { manifest, scan, disposableSandbox } = input;
  const { risk, reasons } = classifyRisk(input);
  const reasonsAll = [...reasons];

  const cap = (requested: number, ceiling: number): number => {
    if (requested > ceiling) {
      reasonsAll.push(`requested ${requested} clamped to ${ceiling}`);
      return ceiling;
    }
    return requested;
  };

  const ceilingByRisk: Record<RiskClass, { memoryMb: number; cpus: number; pids: number }> = {
    low: { memoryMb: 1024, cpus: 1, pids: 128 },
    medium: { memoryMb: 2048, cpus: 2, pids: 256 },
    high: { memoryMb: 4096, cpus: 2, pids: 512 },
    critical: { memoryMb: 4096, cpus: 4, pids: 512 },
  };
  const ceiling = ceilingByRisk[risk];

  const filesystem = manifest.runtime.writablePaths.length === 0 ? 'read-only' : 'workspace';
  const network = manifest.runtime.network.length === 0 ? 'none' : 'egress-allowlist';

  const requiresHumanApproval =
    risk === 'critical' || risk === 'high' || scan?.verdict !== 'pass' || (manifest.localPatches.length > 0 && risk !== 'low');

  if (risk === 'critical') reasonsAll.push('critical risk requires human approval before first run');
  if (manifest.localPatches.length > 0 && requiresHumanApproval) {
    reasonsAll.push('local patches move the artifact away from the reviewed upstream digest');
  }

  return {
    risk,
    memoryMb: cap(manifest.runtime.memoryMb, ceiling.memoryMb),
    cpus: cap(manifest.runtime.cpus, ceiling.cpus),
    pids: ceiling.pids,
    network,
    networkAllowlist: network === 'none' ? [] : [...manifest.runtime.network],
    filesystem,
    secrets: risk === 'critical' ? [] : manifest.secrets.map((secret) => secret.name),
    requiresHumanApproval,
    internalOnly: !disposableSandbox && (risk === 'critical' || risk === 'high'),
    reasons: reasonsAll,
  };
}
