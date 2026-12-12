/**
 * Firecracker backend skeleton.
 *
 * This is the honest part of the VM story: there is no Firecracker execution
 * path in this repository yet, and no KVM host in CI, so the backend never
 * reports itself as available. It probes two things and refuses:
 *
 *  1. the guest image must be pinned by digest (`guestImageProblems`);
 *  2. `/dev/kvm` must exist and be accessible to this process.
 *
 * If either fails, capability is `available: false` with a machine-readable
 * reason. If both pass, capability is still unavailable with
 * `execution-not-implemented`, because booting a microVM requires a real
 * implementation, not a stub that executes on the host. `execute` refuses in
 * every case; nothing here can be mistaken for a running VM, and no container
 * is ever presented as one.
 *
 * The real-isolation proof remains BLOCKED until a KVM host boots this backend
 * and the tests in `tests/runner-vm.test.ts` run against it. Until then the
 * tier router keeps refusing `critical` tools.
 */

import { accessSync, constants } from 'node:fs';
import type { VMBackend, VMBackendCapability } from './backend.js';
import { type GuestImage, type VMExecutionResult, type VMRunRequest, guestImageProblems } from './contracts.js';

export interface FirecrackerOptions {
  image: GuestImage;
  /** KVM device to probe. Default `/dev/kvm`. */
  kvmPath?: string;
  /** Test seam: replace the filesystem probe. Production never sets this. */
  devicePresent?: (path: string) => boolean;
}

function defaultDevicePresent(path: string): boolean {
  try {
    accessSync(path, constants.R_OK | constants.W_OK);
    return true;
  } catch {
    return false;
  }
}

/** Synchronous capability probe. Pure except for one filesystem access. */
export function firecrackerCapability(options: FirecrackerOptions): VMBackendCapability {
  const imageProblems = guestImageProblems(options.image);
  if (imageProblems.length > 0) {
    return { backend: 'firecracker', available: false, kvm: false, reason: 'invalid-guest-image', details: imageProblems.join('; ') };
  }
  const kvmPath = options.kvmPath ?? '/dev/kvm';
  const present = options.devicePresent ?? defaultDevicePresent;
  if (!present(kvmPath)) {
    return { backend: 'firecracker', available: false, kvm: false, reason: 'kvm-unavailable', details: `${kvmPath} is not accessible` };
  }
  return {
    backend: 'firecracker',
    available: false,
    kvm: true,
    reason: 'execution-not-implemented',
    details: 'the Firecracker execution path is not implemented in this repository; a KVM host and integration proof are required',
  };
}

function refused(detail: string): VMExecutionResult {
  const at = new Date().toISOString();
  return {
    ok: false,
    detail,
    measuredDigest: '',
    durationMs: 0,
    lifecycle: [
      { at, state: 'queued' },
      { at, state: 'refused', detail },
    ],
  };
}

/** A backend that can describe why it cannot run, and refuses to run until it can. */
export function firecrackerBackend(options: FirecrackerOptions): VMBackend {
  return {
    name: 'firecracker',
    async capability(): Promise<VMBackendCapability> {
      return firecrackerCapability(options);
    },
    async execute(_request: VMRunRequest & { signal: AbortSignal }): Promise<VMExecutionResult> {
      void _request;
      const capability = firecrackerCapability(options);
      return refused(`firecracker backend refused: ${capability.reason ?? 'unavailable'}; not executed`);
    },
    async cancel(): Promise<void> {
      // Nothing was ever started, so there is nothing to kill.
    },
  };
}
