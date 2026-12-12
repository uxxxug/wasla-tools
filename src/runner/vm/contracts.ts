/**
 * Contract for the VM runner control plane.
 *
 * This is the boundary a VM-backed executor (`runner/vm/backend.ts`,
 * `runner/vm/firecracker.ts`) must satisfy before the tier router will accept
 * a `critical` run. It is deliberately narrow and data-only:
 *
 *  - a request names the tool, capability, input, isolation profile, reviewed
 *    artifact digest, timeout and the digest-pinned guest image;
 *  - a job has an explicit lifecycle, so a result cannot appear without the
 *    states that produced it;
 *  - an attestation records what the VM actually was (fresh kernel, pinned
 *    image, destroyed instance), not what the caller hoped for.
 *
 * Nothing here executes. Validation is pure, so every refusal path is
 * testable without KVM, a VM image or a hypervisor.
 */

import type { IsolationProfile, RiskClass } from '../../contracts.js';
import { parseAllowlist } from '../egress.js';

/** Upper bound on a VM run's requested timeout; a larger value is refused, never clamped. */
export const VM_MAX_TIMEOUT_MS = 300_000;

const SHA256_RE = /^sha256:[0-9a-f]{64}$/;
const RUN_ID_RE = /^[A-Za-z0-9._:-]{1,128}$/;
const ID_RE = /^[A-Za-z0-9._:/-]{1,256}$/;
const INSTANCE_RE = /^[A-Za-z0-9._:-]{1,128}$/;
const RISKS: readonly RiskClass[] = ['low', 'medium', 'high', 'critical'];

/** A guest image pinned by digest. Every field is a digest except the reference used to fetch it. */
export interface GuestImage {
  backend: 'firecracker';
  /** Immutable reference the digests were obtained from (e.g. an OCI reference with a digest). */
  imageRef: string;
  kernelDigest: string;
  rootfsDigest: string;
  /** Digest of the Firecracker binary itself, so the VMM is pinned too. */
  vmmDigest: string;
  /** Digest of the compiled seccomp program the VMM is started with (`--seccomp-filter`). */
  vmmSeccompDigest: string;
}

export function isSha256(value: unknown): value is string {
  return typeof value === 'string' && SHA256_RE.test(value);
}

/** Problems with a guest image declaration. Empty means every component is pinned by sha256. */
export function guestImageProblems(image: Partial<GuestImage> | undefined): string[] {
  if (!image || typeof image !== 'object') return ['guest image is required'];
  const problems: string[] = [];
  if (image.backend !== 'firecracker') problems.push('guest image backend must be firecracker');
  if (typeof image.imageRef !== 'string' || image.imageRef.trim() === '') problems.push('guest image imageRef is required');
  for (const field of ['kernelDigest', 'rootfsDigest', 'vmmDigest', 'vmmSeccompDigest'] as const) {
    if (!isSha256(image[field])) problems.push(`guest image ${field} must be sha256:<64 hex>`);
  }
  return problems;
}

/**
 * Job states. `queued` is the only start; every non-terminal state may move to
 * a terminal one; terminal states never move. There is no path from a terminal
 * state back to running, so a replayed or reordered event list is rejected.
 */
export type VMJobState = 'queued' | 'provisioning' | 'running' | 'succeeded' | 'failed' | 'refused' | 'timed-out' | 'cancelled';

const TRANSITIONS: Readonly<Record<VMJobState, readonly VMJobState[]>> = {
  queued: ['provisioning', 'refused', 'cancelled'],
  provisioning: ['running', 'failed', 'refused', 'timed-out', 'cancelled'],
  running: ['succeeded', 'failed', 'timed-out', 'cancelled'],
  succeeded: [],
  failed: [],
  refused: [],
  'timed-out': [],
  cancelled: [],
};

export const VM_TERMINAL_STATES: readonly VMJobState[] = Object.freeze(['succeeded', 'failed', 'refused', 'timed-out', 'cancelled']);

export function isVMJobState(value: unknown): value is VMJobState {
  return typeof value === 'string' && Object.prototype.hasOwnProperty.call(TRANSITIONS, value);
}

export function isTerminalVMState(state: VMJobState): boolean {
  return VM_TERMINAL_STATES.includes(state);
}

export function canTransition(from: VMJobState, to: VMJobState): boolean {
  return TRANSITIONS[from].includes(to);
}

export interface VMJobEvent {
  at: string;
  state: VMJobState;
  detail?: string;
}

/** Problems with a lifecycle event list. Empty means a valid path from `queued` to one terminal state. */
export function lifecycleProblems(events: VMJobEvent[] | undefined): string[] {
  if (!Array.isArray(events) || events.length === 0) return ['job lifecycle is required'];
  const problems: string[] = [];
  if (events[0]!.state !== 'queued') problems.push('job lifecycle must start at queued');
  let previous = events[0]!;
  for (const event of events.slice(1)) {
    if (!isVMJobState(event.state)) {
      problems.push(`unknown job state ${String(event.state)}`);
      continue;
    }
    if (!canTransition(previous.state, event.state)) {
      problems.push(`illegal job transition ${previous.state} -> ${event.state}`);
    }
    previous = event;
  }
  for (const event of events) {
    if (typeof event.at !== 'string' || Number.isNaN(Date.parse(event.at))) problems.push(`job state ${event.state} has no valid timestamp`);
  }
  const ordered = events.every((event, index) => index === 0 || Date.parse(event.at) >= Date.parse(events[index - 1]!.at));
  if (!ordered) problems.push('job lifecycle timestamps go backwards');
  const last = events[events.length - 1]!.state;
  if (!isTerminalVMState(last)) problems.push(`job lifecycle ended in non-terminal state ${last}`);
  return problems;
}

export interface VMRunRequest {
  runId: string;
  toolId: string;
  capability: string;
  input: unknown;
  isolation: IsolationProfile;
  /** Digest of the reviewed artifact the VM is allowed to execute. */
  expectedDigest: string;
  timeoutMs: number;
  correlationId?: string;
  /** Guest image the VM must boot; digests are compared with the attestation. */
  image: GuestImage;
}

/** Problems with a VM run request. Empty means it may be handed to a backend. */
export function vmRunRequestProblems(request: Partial<VMRunRequest> | undefined): string[] {
  if (!request || typeof request !== 'object') return ['vm run request is required'];
  const problems: string[] = [];
  if (typeof request.runId !== 'string' || !RUN_ID_RE.test(request.runId)) problems.push('runId is invalid');
  if (typeof request.toolId !== 'string' || !ID_RE.test(request.toolId)) problems.push('toolId is invalid');
  if (typeof request.capability !== 'string' || request.capability.trim() === '') problems.push('capability is required');
  if (!isSha256(request.expectedDigest)) problems.push('expectedDigest must be sha256:<64 hex>');
  if (typeof request.timeoutMs !== 'number' || !Number.isInteger(request.timeoutMs) || request.timeoutMs <= 0) {
    problems.push('timeoutMs must be a positive integer');
  } else if (request.timeoutMs > VM_MAX_TIMEOUT_MS) {
    problems.push(`timeoutMs exceeds the vm runner limit of ${VM_MAX_TIMEOUT_MS}`);
  }
  if (request.correlationId !== undefined && (typeof request.correlationId !== 'string' || !RUN_ID_RE.test(request.correlationId))) {
    problems.push('correlationId is invalid');
  }
  const isolation = request.isolation;
  if (!isolation || typeof isolation !== 'object') {
    problems.push('isolation profile is required');
  } else {
    if (!RISKS.includes(isolation.risk)) problems.push(`unknown risk tier ${String(isolation.risk)}`);
    if (isolation.network === 'host') problems.push('vm runs never use the host network');
    if (isolation.network === 'egress-allowlist') {
      if (!Array.isArray(isolation.networkAllowlist) || isolation.networkAllowlist.length === 0) {
        problems.push('egress-allowlist requires a non-empty allowlist');
      } else {
        try {
          parseAllowlist(isolation.networkAllowlist);
        } catch (error) {
          problems.push((error as Error).message);
        }
      }
    }
  }
  problems.push(...guestImageProblems(request.image));
  return problems;
}

/**
 * What a VM backend returns. `attestation` is mandatory: a result without one
 * is a failure, never a success. The executor (`backend.ts`) verifies it
 * against the request and the pinned image before mapping it to an
 * `ExecutorResult`.
 */
export interface VMExecutionResult {
  ok: boolean;
  output?: unknown;
  detail: string;
  measuredDigest: string;
  durationMs: number;
  attestation?: VMAttestation;
  lifecycle: VMJobEvent[];
  facts?: Record<string, unknown>;
}

export interface VMEgressDecision {
  host: string;
  port: number;
  decision: 'allowed' | 'denied';
  reason?: string;
}

/**
 * Measured facts about the microVM that ran the job. `ephemeral` and
 * `destroyed` are literal `true`: a shared or surviving VM is not acceptable
 * evidence for a `critical` run.
 */
export interface VMAttestation {
  level: 'vm';
  backend: 'firecracker';
  /** Unique id of this microVM instance. */
  instanceId: string;
  ephemeral: true;
  destroyed: true;
  /** The VMM had a KVM device. Without it the backend must not produce this record. */
  kvm: true;
  guest: GuestImage;
  /** Digest of the artifact bytes the VM executed, measured by the VM. */
  artifactDigest: string;
  /** sha256 of the seccomp program applied inside the guest boundary. */
  seccomp: string | null;
  cgroup: boolean;
  network: 'none' | 'egress-proxy';
  egress?: {
    mode: 'none' | 'allowlist';
    allowlist: string[];
    decisions: VMEgressDecision[];
  };
  /**
   * The kernel the job actually ran on, measured inside the guest, next to
   * the host's. A namespace sandbox shares the host kernel and therefore its
   * boot id; a microVM boots its own kernel and gets a fresh one.
   */
  kernel: {
    guestRelease: string;
    guestVersion: string;
    guestBootId: string;
    hostRelease: string;
    hostBootId: string;
  };
  /** What the VM was given (configured) and what the guest saw (measured). */
  resources: {
    vcpus: number;
    memoryMib: number;
    guestCpus: number;
    guestMemTotalKb: number;
  };
  startedAt: string;
  endedAt: string;
}

export function isInstanceId(value: unknown): value is string {
  return typeof value === 'string' && INSTANCE_RE.test(value);
}
