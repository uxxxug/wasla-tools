/**
 * VM backend interface and the fail-closed executor that sits in front of it.
 *
 * The interface is intentionally small: a backend can say whether it is
 * usable (`capability`) and can run one job (`execute`), optionally cancelling
 * one (`cancel`). It cannot report success without an attestation, because the
 * executor verifies the attestation (`runner/vm/attestation.ts`) and refuses
 * the result otherwise.
 *
 * Refusal paths, all of which return `ok: false` before any VM work:
 *
 *  - a malformed request;
 *  - no backend configured (the state of this repository without a KVM host);
 *  - a backend whose capability probe says it is unavailable;
 *  - a backend that throws, or a run that exceeds its timeout or is cancelled;
 *  - an invalid job lifecycle, a missing or mismatched attestation, or an
 *    attested boundary weaker than `vm`.
 *
 * The timeout is enforced here, not trusted from the backend: a backend that
 * ignores the abort signal still cannot keep the caller waiting past the
 * deadline, and `cancel` is invoked as the kill switch.
 */

import type { Executor, ExecutorResult, RunnerCapabilities } from '../../orchestrator.js';
import type { Enforcement } from '../tiers.js';
import { type GuestImage, type VMAttestation, type VMExecutionResult, type VMRunRequest, lifecycleProblems, vmRunRequestProblems } from './contracts.js';
import { vmAttestationProblems } from './attestation.js';

export interface VMBackendCapability {
  backend: 'firecracker';
  /** True only when the backend can actually boot a microVM on this host. */
  available: boolean;
  /** Whether a KVM device was found. A backend without it must never say available. */
  kvm: boolean;
  /** Machine-readable reason when unavailable (e.g. `kvm-unavailable`, `execution-not-implemented`). */
  reason?: string;
  details?: string;
}

export interface VMBackend {
  readonly name: string;
  /** Probes the host. Must not boot a VM or mutate state. */
  capability(): Promise<VMBackendCapability>;
  /** Runs exactly one job in a fresh microVM. Must honour `signal` by destroying the instance. */
  execute(request: VMRunRequest & { signal: AbortSignal }): Promise<VMExecutionResult>;
  /** Kill switch for a job that exceeded its deadline or was cancelled. Best effort; never throws. */
  cancel?(runId: string): Promise<void>;
}

export interface VMExecutorOptions {
  /** Absent means no VM backend is configured; every run is refused. */
  backend?: VMBackend;
  /** The digest-pinned guest image every VM run must boot. Required when a backend is configured. */
  image?: GuestImage;
}

function refusal(detail: string, started: number): ExecutorResult {
  return { ok: false, detail, measuredDigest: '', durationMs: Date.now() - started };
}

function enforcementOf(attestation: VMAttestation): Enforcement {
  return {
    runner: attestation.backend,
    level: 'vm',
    seccomp: attestation.seccomp,
    cgroup: attestation.cgroup,
    network: attestation.network,
  };
}

/** Wraps a VM backend as an `Executor`. Refuses rather than degrading when no usable VM exists. */
export function createVMExecutor(options: VMExecutorOptions = {}): Executor & { capabilities(): Promise<Omit<RunnerCapabilities, 'killSwitch'>> } {
  return {
    async capabilities(): Promise<Omit<RunnerCapabilities, 'killSwitch'>> {
      let capability: VMBackendCapability | null = null;
      let reason: string | undefined;
      if (!options.backend) reason = 'vm backend not configured';
      else {
        try {
          capability = await options.backend.capability();
          if (!capability.available) reason = `vm backend unavailable: ${capability.reason ?? 'unknown'}`;
        } catch (error) {
          reason = `vm backend capability probe failed: ${(error as Error).message}`;
        }
      }
      const tier = reason ? { runs: false, boundary: null, reason } : { runs: true, boundary: 'vm' as const };
      return {
        runner: options.backend?.name ?? 'vm',
        production: false,
        tiers: { low: { ...tier }, medium: { ...tier }, high: { ...tier }, critical: { ...tier } },
        details: { kvm: capability?.kvm ?? false, ...(options.image ? { imageRef: options.image.imageRef } : {}) },
      };
    },
    async execute(request): Promise<ExecutorResult> {
      const started = Date.now();
      const backend = options.backend;
      if (!backend) {
        return refusal('vm backend not configured; critical-risk tools require a VM runner; not executed', started);
      }
      const vmRequest: VMRunRequest = {
        runId: request.runId,
        toolId: request.tool.manifest.id,
        capability: request.capability,
        input: request.input,
        isolation: request.isolation,
        expectedDigest: request.tool.manifest.source.digest,
        timeoutMs: request.timeoutMs,
        correlationId: request.correlationId,
        image: options.image as GuestImage,
      };
      const problems = vmRunRequestProblems(vmRequest);
      if (problems.length > 0) return refusal(`vm run refused: ${problems.join('; ')}; not executed`, started);

      let capability: VMBackendCapability;
      try {
        capability = await backend.capability();
      } catch (error) {
        return refusal(`vm backend capability probe failed: ${(error as Error).message}; not executed`, started);
      }
      if (!capability.available) {
        const reason = capability.reason ?? 'unavailable';
        const details = capability.details ? ` (${capability.details})` : '';
        return refusal(`vm backend unavailable: ${reason}${details}; not executed`, started);
      }

      const controller = new AbortController();
      let settled = false;
      let timer: NodeJS.Timeout | undefined;
      const kill = (): void => {
        try {
          void backend.cancel?.(vmRequest.runId)?.catch(() => undefined);
        } catch {
          // A best-effort kill switch never changes the outcome.
        }
      };
      const onAbort = (): void => {
        if (settled) return;
        controller.abort();
        kill();
      };
      if (request.signal.aborted) onAbort();
      else request.signal.addEventListener('abort', onAbort, { once: true });

      const deadline = new Promise<{ kind: 'timeout' }>((resolve) => {
        timer = setTimeout(() => {
          if (settled) return;
          controller.abort();
          kill();
          resolve({ kind: 'timeout' });
        }, request.timeoutMs);
      });
      let onCancel: (() => void) | undefined;
      const cancelled = new Promise<{ kind: 'cancelled' }>((resolve) => {
        if (request.signal.aborted) return resolve({ kind: 'cancelled' });
        onCancel = () => resolve({ kind: 'cancelled' });
        request.signal.addEventListener('abort', onCancel, { once: true });
      });

      let outcome: { kind: 'result'; result: VMExecutionResult } | { kind: 'timeout' } | { kind: 'cancelled' };
      try {
        outcome = await Promise.race([
          backend.execute({ ...vmRequest, signal: controller.signal }).then((result) => ({ kind: 'result' as const, result })),
          deadline,
          cancelled,
        ]);
      } catch (error) {
        return refusal(`vm backend failed: ${(error as Error).message}`, started);
      } finally {
        settled = true;
        if (timer) clearTimeout(timer);
        request.signal.removeEventListener('abort', onAbort);
        if (onCancel) request.signal.removeEventListener('abort', onCancel);
      }

      if (outcome.kind === 'timeout') {
        return { ok: false, detail: `vm run timed out after ${request.timeoutMs}ms; instance kill requested; not verified`, measuredDigest: '', durationMs: Date.now() - started };
      }
      if (outcome.kind === 'cancelled') {
        return { ok: false, detail: 'vm run cancelled; instance kill requested; not verified', measuredDigest: '', durationMs: Date.now() - started };
      }

      const result = outcome.result;
      const lifecycle = lifecycleProblems(result.lifecycle);
      if (lifecycle.length > 0) {
        return { ok: false, detail: `vm result rejected: ${lifecycle.join('; ')}`, measuredDigest: '', durationMs: Date.now() - started };
      }
      const terminal = result.lifecycle[result.lifecycle.length - 1]!.state;
      if (result.ok && terminal !== 'succeeded') {
        return { ok: false, detail: `vm result rejected: ok result ended in ${terminal}`, measuredDigest: result.measuredDigest, durationMs: result.durationMs };
      }
      if (!result.ok && terminal === 'succeeded') {
        return { ok: false, detail: 'vm result rejected: failed result ended in succeeded', measuredDigest: result.measuredDigest, durationMs: result.durationMs };
      }

      if (!result.ok) {
        const facts = result.attestation ? { ...result.facts, vm: { instanceId: result.attestation.instanceId, destroyed: result.attestation.destroyed } } : result.facts;
        return { ok: false, detail: result.detail, measuredDigest: result.measuredDigest, durationMs: result.durationMs, ...(facts ? { facts } : {}) };
      }

      const attestationProblems = vmAttestationProblems({ request: vmRequest, attestation: result.attestation, measuredDigest: result.measuredDigest });
      if (attestationProblems.length > 0) {
        return { ok: false, detail: `vm attestation rejected: ${attestationProblems.join('; ')}`, measuredDigest: '', durationMs: result.durationMs };
      }
      const attestation = result.attestation!;
      const measured = (result.facts?.vm ?? {}) as Record<string, unknown>;
      const facts = {
        ...result.facts,
        vm: {
          // Backend measurements (cgroup usage and limits, destroy proof, VMM
          // seccomp sample) are kept; attested fields below take precedence.
          ...measured,
          backend: attestation.backend,
          instanceId: attestation.instanceId,
          ephemeral: attestation.ephemeral,
          destroyed: attestation.destroyed,
          kvm: attestation.kvm,
          guest: attestation.guest,
          artifactDigest: attestation.artifactDigest,
          kernel: attestation.kernel,
          resources: attestation.resources,
          ...(attestation.egress ? { egress: attestation.egress } : {}),
        },
      };
      return {
        ok: true,
        output: result.output,
        detail: result.detail,
        measuredDigest: result.measuredDigest,
        durationMs: result.durationMs,
        enforcement: enforcementOf(attestation),
        facts,
      };
    },
  };
}
