/**
 * Attestation verification for VM-backed runs.
 *
 * A VM backend's word is not evidence. Every field that matters is checked
 * against the request and the digest-pinned guest image before the executor
 * maps an attestation to an `Enforcement`:
 *
 *  - the boundary must be a live KVM-backed microVM (`level: vm`, `kvm: true`)
 *    with a pinned kernel, rootfs and VMM, and a seccomp program;
 *  - the instance must be ephemeral and already destroyed, so consecutive runs
 *    cannot share state;
 *  - the artifact the VM measured must equal both the reviewed digest in the
 *    request and the digest the executor reports upward;
 *  - the network must match the profile: none, or the same allowlist enforced
 *    by a host-side proxy, with every recorded decision allowed and inside the
 *    allowlist. A `host` network attestation can never be produced.
 *
 * Any problem makes the result unusable (`ok: false`), which is the same
 * fail-closed outcome as a refusal.
 */

import type { VMAttestation, VMRunRequest } from './contracts.js';
import { guestImageProblems, isInstanceId, isSha256 } from './contracts.js';
import { parseAllowlist } from '../egress.js';

function canonical(entries: string[]): string[] | null {
  try {
    const parsed = parseAllowlist(entries).map((rule) => `${rule.host}:${rule.port}`);
    return [...new Set(parsed)].sort();
  } catch {
    return null;
  }
}

function sameList(a: string[], b: string[]): boolean {
  return a.length === b.length && a.every((value, index) => value === b[index]);
}

export interface VMAttestationCheck {
  request: VMRunRequest;
  attestation: VMAttestation | undefined;
  /** Digest the executor will report upward; when present it must equal the attested artifact digest. */
  measuredDigest?: string;
}

/** Problems with an attestation for this request. Empty means the attested boundary is acceptable. */
export function vmAttestationProblems(check: VMAttestationCheck): string[] {
  const { request, attestation } = check;
  if (!attestation || typeof attestation !== 'object') return ['vm result has no attestation'];
  const problems: string[] = [];
  const a = attestation as VMAttestation;

  if (a.level !== 'vm') problems.push(`attested isolation level is ${String(a.level)}, not vm`);
  if (a.backend !== 'firecracker') problems.push(`attested backend is ${String(a.backend)}, not firecracker`);
  if (a.kvm !== true) problems.push('attestation does not record a KVM device');
  if (!isInstanceId(a.instanceId)) problems.push('attestation has no valid instance id');
  if (a.ephemeral !== true) problems.push('attestation does not record an ephemeral instance');
  if (a.destroyed !== true) problems.push('attestation does not record the instance destroyed');

  const guestProblems = guestImageProblems(a.guest);
  problems.push(...guestProblems.map((problem) => `attested guest image: ${problem}`));
  if (guestProblems.length === 0) {
    for (const field of ['backend', 'imageRef', 'kernelDigest', 'rootfsDigest', 'vmmDigest'] as const) {
      if (a.guest[field] !== request.image[field]) {
        problems.push(`attested guest image ${field} does not match the pinned image`);
      }
    }
  }

  if (!isSha256(a.artifactDigest)) problems.push('attestation artifactDigest must be sha256:<64 hex>');
  else if (a.artifactDigest !== request.expectedDigest) problems.push('attested artifact digest does not match the reviewed digest');
  if (check.measuredDigest !== undefined && a.artifactDigest !== check.measuredDigest) {
    problems.push('attested artifact digest does not match the measured digest');
  }

  if (!isSha256(a.seccomp)) problems.push('vm tier requires an attested seccomp program');
  if (a.cgroup !== true) problems.push('vm tier requires attested cgroup v2 limits');

  if (a.network !== 'none' && a.network !== 'egress-proxy') {
    problems.push(`attested network ${String(a.network)} is not permitted for a vm run`);
  } else if (request.isolation.network === 'none') {
    if (a.network !== 'none') problems.push(`profile has no network; attestation says ${a.network}`);
    if (a.egress && (a.egress.mode !== 'none' || (Array.isArray(a.egress.decisions) && a.egress.decisions.length > 0))) {
      problems.push('profile has no network; attestation records egress activity');
    }
  } else if (request.isolation.network === 'egress-allowlist') {
    if (a.network !== 'egress-proxy') problems.push(`profile allows egress only via allowlist; attestation says ${a.network}`);
    if (!a.egress || a.egress.mode !== 'allowlist') {
      problems.push('profile allows egress only via allowlist; attestation does not record the allowlist proxy');
    } else {
      const expected = canonical(request.isolation.networkAllowlist);
      const attested = canonical(a.egress.allowlist);
      if (expected === null) problems.push('request allowlist is invalid');
      else if (attested === null) problems.push('attested allowlist is invalid');
      else if (!sameList(expected, attested)) problems.push('attested allowlist does not match the profile allowlist');
      if (expected !== null) {
        if (!Array.isArray(a.egress.decisions)) {
          problems.push('attested egress decisions must be an array');
        } else {
          for (const decision of a.egress.decisions) {
            const entry = `${String(decision.host).toLowerCase()}:${decision.port}`;
            if (!expected.includes(entry)) problems.push(`attested egress decision for ${entry} is not in the allowlist`);
            if (decision.decision !== 'allowed') problems.push(`attested egress to ${entry} was denied but the run continued`);
          }
        }
      }
    }
  }

  for (const [name, value] of [['startedAt', a.startedAt], ['endedAt', a.endedAt]] as const) {
    if (typeof value !== 'string' || Number.isNaN(Date.parse(value))) problems.push(`attestation ${name} is not a timestamp`);
  }
  if (typeof a.startedAt === 'string' && typeof a.endedAt === 'string' && Date.parse(a.endedAt) < Date.parse(a.startedAt)) {
    problems.push('attestation endedAt precedes startedAt');
  }
  return problems;
}
