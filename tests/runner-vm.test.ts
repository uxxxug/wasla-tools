import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import type { IsolationProfile } from '../src/contracts.js';
import { createTieredExecutor } from '../src/runner/tiered.js';
import { createVMExecutor, type VMBackend, type VMBackendCapability } from '../src/runner/vm/backend.js';
import { vmAttestationProblems } from '../src/runner/vm/attestation.js';
import {
  type GuestImage,
  type VMAttestation,
  type VMExecutionResult,
  type VMJobEvent,
  type VMRunRequest,
  canTransition,
  guestImageProblems,
  lifecycleProblems,
  vmRunRequestProblems,
} from '../src/runner/vm/contracts.js';
import { firecrackerBackend, firecrackerCapability } from '../src/runner/vm/firecracker.js';
import { vmRunnerFromEnv } from '../src/runner/vm/main.js';
import { DIGEST } from './fixtures.js';

const sha = (char: string): string => `sha256:${char.repeat(64)}`;
const IMAGE: GuestImage = {
  backend: 'firecracker',
  imageRef: 'registry.example/wasla/guest@sha256:' + 'e'.repeat(64),
  kernelDigest: sha('1'),
  rootfsDigest: sha('2'),
  vmmDigest: sha('3'),
  vmmSeccompDigest: sha('c'),
};

function profile(overrides: Partial<IsolationProfile> = {}): IsolationProfile {
  return {
    risk: 'critical',
    memoryMb: 256,
    cpus: 1,
    pids: 64,
    network: 'none',
    networkAllowlist: [],
    filesystem: 'read-only',
    secrets: [],
    requiresHumanApproval: false,
    internalOnly: false,
    reasons: [],
    ...overrides,
  };
}

function request(overrides: Partial<VMRunRequest> = {}): VMRunRequest {
  return {
    runId: 'run-1:a',
    toolId: 'acme/tool',
    capability: 'text.extract',
    input: { text: 'a' },
    isolation: profile(),
    expectedDigest: DIGEST,
    timeoutMs: 1000,
    image: IMAGE,
    ...overrides,
  };
}


function executionOf(run: VMRunRequest, signal: AbortSignal = new AbortController().signal) {
  return {
    runId: run.runId,
    tool: { manifest: { id: run.toolId, source: { digest: run.expectedDigest } }, state: 'available', evidenceIds: [], history: [] } as never,
    isolation: run.isolation,
    capability: run.capability,
    input: run.input,
    timeoutMs: run.timeoutMs,
    signal,
    ...(run.correlationId ? { correlationId: run.correlationId } : {}),
  };
}

function execution(overrides: Partial<VMRunRequest> = {}, signal?: AbortSignal) {
  return executionOf(request(overrides), signal);
}

function lifecycle(states: VMJobEvent['state'][] = ['queued', 'provisioning', 'running', 'succeeded']): VMJobEvent[] {
  return states.map((state, index) => ({ at: new Date(Date.UTC(2026, 0, 1, 0, 0, index)).toISOString(), state }));
}

function attestation(overrides: Partial<VMAttestation> = {}): VMAttestation {
  return {
    level: 'vm',
    backend: 'firecracker',
    instanceId: 'vm-abc123',
    ephemeral: true,
    destroyed: true,
    kvm: true,
    guest: { ...IMAGE },
    artifactDigest: DIGEST,
    seccomp: sha('c'),
    cgroup: true,
    network: 'none',
    kernel: {
      guestRelease: '6.1.188+',
      guestVersion: 'Linux version 6.1.188+',
      guestBootId: '11111111-2222-4333-8444-555555555555',
      hostRelease: '7.0.0-1020-azure',
      hostBootId: '99999999-8888-4777-8666-555555555555',
    },
    resources: { vcpus: 1, memoryMib: 256, guestCpus: 1, guestMemTotalKb: 220_000 },
    startedAt: '2026-01-01T00:00:00.000Z',
    endedAt: '2026-01-01T00:00:02.000Z',
    ...overrides,
  };
}

function result(overrides: Partial<VMExecutionResult> = {}): VMExecutionResult {
  return {
    ok: true,
    output: { text: 'a', length: 1 },
    detail: 'completed',
    measuredDigest: DIGEST,
    durationMs: 2,
    attestation: attestation(),
    lifecycle: lifecycle(),
    ...overrides,
  };
}

interface Scripted {
  backend: VMBackend;
  calls: { executed: number; cancelled: string[] };
}

function scripted(options: {
  capability?: VMBackendCapability;
  execute?: (request: VMRunRequest & { signal: AbortSignal }) => Promise<VMExecutionResult>;
} = {}): Scripted {
  const calls = { executed: 0, cancelled: [] as string[] };
  const backend: VMBackend = {
    name: 'scripted-test-backend',
    async capability() {
      return options.capability ?? { backend: 'firecracker', available: true, kvm: true };
    },
    async execute(req) {
      calls.executed += 1;
      if (options.execute) return options.execute(req);
      return result();
    },
    async cancel(runId) {
      calls.cancelled.push(runId);
    },
  };
  return { backend, calls };
}

describe('vm guest image and request contract', () => {
  it('requires every guest component to be pinned by sha256', () => {
    expect(guestImageProblems(IMAGE)).toEqual([]);
    expect(guestImageProblems({ ...IMAGE, kernelDigest: 'sha256:short' })).toContain('guest image kernelDigest must be sha256:<64 hex>');
    expect(guestImageProblems({ ...IMAGE, backend: 'docker' as GuestImage['backend'] })).toContain('guest image backend must be firecracker');
    expect(guestImageProblems({ ...IMAGE, imageRef: ' ' })).toContain('guest image imageRef is required');
  });

  it('accepts a well-formed critical request', () => {
    expect(vmRunRequestProblems(request())).toEqual([]);
  });

  it('refuses host network, unbounded timeouts, and unpinned or malformed egress', () => {
    expect(vmRunRequestProblems(request({ timeoutMs: 300_001 }))).toContain('timeoutMs exceeds the vm runner limit of 300000');
    expect(vmRunRequestProblems(request({ timeoutMs: 0 }))).toContain('timeoutMs must be a positive integer');
    expect(vmRunRequestProblems(request({ isolation: profile({ network: 'host' }) }))).toContain('vm runs never use the host network');
    expect(vmRunRequestProblems(request({ isolation: profile({ network: 'egress-allowlist' }) }))).toContain('egress-allowlist requires a non-empty allowlist');
    expect(vmRunRequestProblems(request({ isolation: profile({ network: 'egress-allowlist', networkAllowlist: ['http://plain.example'] }) }))[0]).toMatch(/only https/);
    expect(vmRunRequestProblems(request({ expectedDigest: 'sha256:nope' }))).toContain('expectedDigest must be sha256:<64 hex>');
  });

  it('enforces the job lifecycle transitions', () => {
    expect(lifecycleProblems(lifecycle())).toEqual([]);
    expect(canTransition('running', 'succeeded')).toBe(true);
    expect(canTransition('succeeded', 'running')).toBe(false);
    expect(lifecycleProblems(lifecycle(['provisioning', 'running', 'succeeded']))).toContain('job lifecycle must start at queued');
    expect(lifecycleProblems(lifecycle(['queued', 'succeeded']))).toContain('illegal job transition queued -> succeeded');
    expect(lifecycleProblems(lifecycle(['queued', 'provisioning', 'running']))).toContain('job lifecycle ended in non-terminal state running');
    const backwards = lifecycle();
    backwards[2]!.at = '2025-01-01T00:00:00.000Z';
    expect(lifecycleProblems(backwards)).toContain('job lifecycle timestamps go backwards');
  });
});

describe('vm attestation shape', () => {
  it('accepts a complete ephemeral destroyed KVM microVM with a matching guest image', () => {
    expect(vmAttestationProblems({ request: request(), attestation: attestation(), measuredDigest: DIGEST })).toEqual([]);
  });

  it('rejects a non-VM, shared, surviving, unseccomped or under-limited instance', () => {
    const base = { request: request(), measuredDigest: DIGEST };
    expect(vmAttestationProblems({ ...base, attestation: attestation({ level: 'namespace-sandbox' as 'vm' }) })[0]).toMatch(/not vm/);
    expect(vmAttestationProblems({ ...base, attestation: attestation({ ephemeral: false as true }) })).toContain('attestation does not record an ephemeral instance');
    expect(vmAttestationProblems({ ...base, attestation: attestation({ destroyed: false as true }) })).toContain('attestation does not record the instance destroyed');
    expect(vmAttestationProblems({ ...base, attestation: attestation({ kvm: false as true }) })).toContain('attestation does not record a KVM device');
    expect(vmAttestationProblems({ ...base, attestation: attestation({ seccomp: null }) })).toContain('vm tier requires an attested seccomp program');
    expect(vmAttestationProblems({ ...base, attestation: attestation({ cgroup: false }) })).toContain('vm tier requires attested cgroup v2 limits');
    expect(vmAttestationProblems({ ...base, attestation: attestation({ seccomp: sha('d') }) })).toContain('attested seccomp program is not the pinned VMM filter');
  });

  it('rejects a run that shared the host kernel (same boot id) or recorded no guest kernel', () => {
    const base = { request: request(), measuredDigest: DIGEST };
    const shared = attestation();
    shared.kernel = { ...shared.kernel, guestBootId: shared.kernel.hostBootId };
    expect(vmAttestationProblems({ ...base, attestation: shared })).toContain('guest boot id equals the host boot id: the job ran on the host kernel, not in a VM');
    expect(vmAttestationProblems({ ...base, attestation: attestation({ kernel: undefined as never }) })).toContain('attestation does not record the guest kernel');
    const garbled = attestation();
    garbled.kernel = { ...garbled.kernel, guestBootId: 'not-a-boot-id' };
    expect(vmAttestationProblems({ ...base, attestation: garbled })).toContain('attestation kernel.guestBootId is not a boot id');
  });

  it('rejects VM resources that differ from the profile or from what the guest saw', () => {
    const base = { request: request(), measuredDigest: DIGEST };
    const r = (resources: Partial<VMAttestation['resources']>) => attestation({ resources: { vcpus: 1, memoryMib: 256, guestCpus: 1, guestMemTotalKb: 220_000, ...resources } });
    expect(vmAttestationProblems({ ...base, attestation: r({ vcpus: 2, guestCpus: 2 }) })).toContain('vm had 2 vCPUs; the profile allows 1');
    expect(vmAttestationProblems({ ...base, attestation: r({ memoryMib: 512 }) })).toContain('vm had 512 MiB; the profile allows 256');
    expect(vmAttestationProblems({ ...base, attestation: r({ guestCpus: 4 }) })).toContain('guest saw 4 CPUs; the VM was configured with 1');
    expect(vmAttestationProblems({ ...base, attestation: r({ guestMemTotalKb: 300 * 1024 }) })).toContain('guest saw 307200 KiB; the VM was configured with 256 MiB');
    expect(vmAttestationProblems({ ...base, attestation: attestation({ resources: undefined as never }) })).toContain('attestation does not record the VM resources');
  });

  it('rejects a guest image or artifact that differs from what was requested', () => {
    const base = { request: request(), measuredDigest: DIGEST };
    expect(vmAttestationProblems({ ...base, attestation: attestation({ guest: { ...IMAGE, kernelDigest: sha('9') } }) })).toContain('attested guest image kernelDigest does not match the pinned image');
    expect(vmAttestationProblems({ ...base, attestation: attestation({ artifactDigest: sha('9') }) })).toContain('attested artifact digest does not match the reviewed digest');
    expect(vmAttestationProblems({ request: request(), attestation: attestation(), measuredDigest: sha('9') })).toContain('attested artifact digest does not match the measured digest');
  });

  it('enforces the egress allowlist at the interface level', () => {
    const egressProfile = profile({ network: 'egress-allowlist', networkAllowlist: ['api.example.com'] });
    const req = request({ isolation: egressProfile });
    const allowed = attestation({
      network: 'egress-proxy',
      egress: { mode: 'allowlist', allowlist: ['api.example.com:443'], decisions: [{ host: 'api.example.com', port: 443, decision: 'allowed' }] },
    });
    expect(vmAttestationProblems({ request: req, attestation: allowed, measuredDigest: DIGEST })).toEqual([]);

    const mismatched = attestation({
      network: 'egress-proxy',
      egress: { mode: 'allowlist', allowlist: ['other.example.com'], decisions: [] },
    });
    expect(vmAttestationProblems({ request: req, attestation: mismatched, measuredDigest: DIGEST })).toContain('attested allowlist does not match the profile allowlist');

    const denied = attestation({
      network: 'egress-proxy',
      egress: { mode: 'allowlist', allowlist: ['api.example.com'], decisions: [{ host: 'api.example.com', port: 443, decision: 'denied' }] },
    });
    expect(vmAttestationProblems({ request: req, attestation: denied, measuredDigest: DIGEST })).toContain('attested egress to api.example.com:443 was denied but the run continued');

    const noNetwork = profile();
    expect(vmAttestationProblems({ request: request({ isolation: noNetwork }), attestation: allowed, measuredDigest: DIGEST })).toContain('profile has no network; attestation says egress-proxy');
  });
});

describe('firecracker capability detection', () => {
  it('refuses an unpinned guest image before probing KVM', () => {
    const probe = firecrackerCapability({ image: { ...IMAGE, rootfsDigest: '' }, devicePresent: () => true });
    expect(probe).toMatchObject({ available: false, reason: 'invalid-guest-image' });
  });

  it('refuses without /dev/kvm and never claims availability', () => {
    const probe = firecrackerCapability({ image: IMAGE, devicePresent: () => false });
    expect(probe).toMatchObject({ available: false, kvm: false, reason: 'kvm-unavailable' });
  });

  it('still refuses with a KVM device when the pinned VMM, filter, kernel and rootfs are not on disk', () => {
    const probe = firecrackerCapability({ image: IMAGE, devicePresent: () => true });
    expect(probe).toMatchObject({ available: false, kvm: true, reason: 'assets-missing' });
  });

  it('never executes without its assets, even when probed directly, and returns a refused lifecycle', async () => {
    const backend = firecrackerBackend({ image: IMAGE, devicePresent: () => true });
    const r = await backend.execute({ ...request(), signal: new AbortController().signal });
    expect(r.ok).toBe(false);
    expect(r.attestation).toBeUndefined();
    expect(r.detail).toMatch(/firecracker backend refused: assets-missing .*; not executed/);
    expect(r.lifecycle.map((event) => event.state)).toEqual(['queued', 'refused']);
  });
});

describe('vm executor refusal and attestation gates', () => {
  it('refuses every run when no VM backend is configured, before touching a backend', async () => {
    const r = await createVMExecutor({ image: IMAGE }).execute(execution());
    expect(r.ok).toBe(false);
    expect(r.detail).toMatch(/vm backend not configured; critical-risk tools require a VM runner; not executed/);
  });

  it('refuses a run the request contract rejects', async () => {
    const { backend, calls } = scripted();
    const r = await createVMExecutor({ backend, image: IMAGE }).execute(execution({ timeoutMs: 999_999 }));
    expect(r.ok).toBe(false);
    expect(r.detail).toMatch(/vm run refused: .*timeoutMs exceeds/);
    expect(calls.executed).toBe(0);
  });

  it('refuses when the capability probe says the backend is unavailable', async () => {
    const { backend, calls } = scripted({ capability: { backend: 'firecracker', available: false, kvm: false, reason: 'kvm-unavailable' } });
    const r = await createVMExecutor({ backend, image: IMAGE }).execute(execution());
    expect(r.detail).toMatch(/vm backend unavailable: kvm-unavailable.*not executed/);
    expect(calls.executed).toBe(0);
  });

  it('accepts a valid attested microVM and exposes only attested enforcement', async () => {
    const { backend } = scripted();
    const r = await createVMExecutor({ backend, image: IMAGE }).execute(execution());
    expect(r).toMatchObject({
      ok: true,
      enforcement: { runner: 'firecracker', level: 'vm', seccomp: sha('c'), cgroup: true, network: 'none' },
      facts: { vm: { instanceId: 'vm-abc123', ephemeral: true, destroyed: true, kvm: true } },
    });
  });

  it('discards an ok result whose attestation is missing, shared, or mismatched', async () => {
    const noAttestation = scripted({ execute: async () => result({ attestation: undefined }) });
    expect((await createVMExecutor({ backend: noAttestation.backend, image: IMAGE }).execute(execution())).detail).toMatch(/vm result has no attestation/);
    const survivor = scripted({ execute: async () => result({ attestation: attestation({ destroyed: false as true }) }) });
    const r = await createVMExecutor({ backend: survivor.backend, image: IMAGE }).execute(execution());
    expect(r.ok).toBe(false);
    expect(r.output).toBeUndefined();
    expect(r.detail).toMatch(/vm attestation rejected: .*destroyed/);
    expect(r.enforcement).toBeUndefined();
  });

  it('refuses a result whose lifecycle is invalid or inconsistent', async () => {
    const badLifecycle = scripted({ execute: async () => result({ lifecycle: lifecycle(['queued', 'provisioning']) }) });
    expect((await createVMExecutor({ backend: badLifecycle.backend, image: IMAGE }).execute(execution())).detail).toMatch(/non-terminal state provisioning/);
    const inconsistent = scripted({ execute: async () => result({ lifecycle: lifecycle(['queued', 'provisioning', 'failed']) }) });
    expect((await createVMExecutor({ backend: inconsistent.backend, image: IMAGE }).execute(execution())).detail).toMatch(/ok result ended in failed/);
  });

  it('rejects an attestation that records denied or out-of-allowlist egress', async () => {
    const req = request({ isolation: profile({ network: 'egress-allowlist', networkAllowlist: ['api.example.com'] }) });
    const denied = attestation({
      network: 'egress-proxy',
      egress: { mode: 'allowlist', allowlist: ['api.example.com'], decisions: [{ host: 'api.example.com', port: 443, decision: 'denied' }] },
    });
    const { backend } = scripted({ execute: async () => result({ attestation: denied }) });
    const r = await createVMExecutor({ backend, image: IMAGE }).execute(executionOf(req));
    expect(r.ok).toBe(false);
    expect(r.detail).toMatch(/was denied but the run continued/);
  });
});

describe('vm timeout and kill switch', () => {
  it('enforces the deadline, aborts the backend signal, and requests a kill', async () => {
    let aborted = false;
    const { backend, calls } = scripted({
      execute: async (req) => {
        await new Promise<void>((resolve) => {
          req.signal.addEventListener('abort', () => {
            aborted = true;
            resolve();
          });
        });
        return result();
      },
    });
    const r = await createVMExecutor({ backend, image: IMAGE }).execute(execution({ timeoutMs: 20 }));
    expect(r.ok).toBe(false);
    expect(r.detail).toMatch(/vm run timed out after 20ms; instance kill requested/);
    expect(aborted).toBe(true);
    expect(calls.cancelled).toEqual(['run-1:a']);
  });

  it('cancels when the caller aborts', async () => {
    const controller = new AbortController();
    let started: () => void = () => undefined;
    const began = new Promise<void>((resolve) => {
      started = resolve;
    });
    const { backend, calls } = scripted({
      execute: async (req) => {
        started();
        await new Promise<void>((resolve) => req.signal.addEventListener('abort', () => resolve()));
        return result();
      },
    });
    const run = createVMExecutor({ backend, image: IMAGE }).execute(execution({ timeoutMs: 5000 }, controller.signal));
    await began;
    controller.abort();
    const r = await run;
    expect(r).toMatchObject({ ok: false });
    expect(r.detail).toMatch(/vm run cancelled; instance kill requested/);
    expect(calls.cancelled).toEqual(['run-1:a']);
  });
});

describe('critical tools remain refused without a proven VM', () => {
  it('routes critical runs to the VM executor, which refuses, and never to the sandbox', async () => {
    const seen: string[] = [];
    const sandbox = {
      async execute() {
        seen.push('sandbox');
        return { ok: true, detail: 'completed', measuredDigest: DIGEST, durationMs: 0 };
      },
    };
    const vm = createVMExecutor({ backend: firecrackerBackend({ image: IMAGE, devicePresent: () => true }), image: IMAGE });
    const tiered = createTieredExecutor({ sandbox, vm });
    const r = await tiered.execute({
      runId: 'r',
      tool: { manifest: { id: 'acme/tool', source: { digest: DIGEST } }, state: 'available', evidenceIds: [], history: [] } as never,
      isolation: profile(),
      capability: 'text.extract',
      input: { text: 'a' },
      timeoutMs: 1000,
      signal: new AbortController().signal,
    });
    expect(r.ok).toBe(false);
    expect(r.detail).toMatch(/vm backend unavailable: assets-missing/);
    expect(seen).toEqual([]);
  });
});

describe('vm runner startup posture', () => {
  const env = (overrides: NodeJS.ProcessEnv = {}): NodeJS.ProcessEnv => ({
    WASLA_TOOLS_ENV: 'development',
    RUNNER_TOKEN: 'x'.repeat(20),
    RUNNER_GUEST_IMAGE_REF: IMAGE.imageRef,
    RUNNER_GUEST_KERNEL_DIGEST: IMAGE.kernelDigest,
    RUNNER_GUEST_ROOTFS_DIGEST: IMAGE.rootfsDigest,
    RUNNER_GUEST_VMM_DIGEST: IMAGE.vmmDigest,
    RUNNER_GUEST_SECCOMP_DIGEST: IMAGE.vmmSeccompDigest,
    ...overrides,
  });

  it('refuses to start with an unpinned guest image', () => {
    expect(() => vmRunnerFromEnv(env({ RUNNER_GUEST_KERNEL_DIGEST: '' }))).toThrow(/invalid-guest-image/);
  });

  it('refuses to start without a KVM device', () => {
    expect(() => vmRunnerFromEnv(env({ RUNNER_KVM_PATH: '/dev/kvm-not-present-wasla' }))).toThrow(/kvm-unavailable/);
  });

  it('refuses to start with a KVM device but no pinned guest assets', () => {
    const dir = mkdtempSync(join(tmpdir(), 'wasla-kvm-'));
    const kvm = join(dir, 'kvm');
    writeFileSync(kvm, '');
    expect(() => vmRunnerFromEnv(env({ RUNNER_KVM_PATH: kvm }))).toThrow(/assets-missing/);
  });
});
