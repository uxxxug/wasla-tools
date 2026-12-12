// VM isolation probe for CI and for hosts.
//
//   BLOCKED   no KVM device or no pinned guest assets: critical tools stay refused.
//   VERIFIED  a real Firecracker microVM booted the pinned guest, ran a probe
//             tool, and the attestation passed the same gate production uses
//             (distinct kernel boot id, pinned digests, seccomp on every VMM
//             thread, cgroup limits, instance destroyed).
//   FAILED    the backend claims availability but a real run did not verify.
//
// It drives the built backend (dist/), never a test double. With
// WASLA_REQUIRE_KVM=1 anything other than VERIFIED exits non-zero, so a CI job
// that is meant to prove isolation cannot pass by being BLOCKED.
//
// Env: RUNNER_GUEST_DIR (guest/build.sh output), RUNNER_VM_CGROUP_PARENT,
// RUNNER_KVM_PATH (default /dev/kvm).
import { createHash } from 'node:crypto';
import { existsSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createVMExecutor } from '../dist/runner/vm/backend.js';
import { firecrackerBackend, firecrackerCapability } from '../dist/runner/vm/firecracker.js';

const requireKvm = process.env.WASLA_REQUIRE_KVM === '1';
const dir = process.env.RUNNER_GUEST_DIR;
const described = dir && existsSync(join(dir, 'image.json')) ? JSON.parse(readFileSync(join(dir, 'image.json'), 'utf8')) : null;
const placeholder = (c) => `sha256:${c.repeat(64)}`;
const image = described?.image ?? {
  backend: 'firecracker',
  imageRef: 'unconfigured',
  kernelDigest: placeholder('1'),
  rootfsDigest: placeholder('2'),
  vmmDigest: placeholder('3'),
  vmmSeccompDigest: placeholder('4'),
};
const assets = dir
  ? { firecracker: join(dir, 'firecracker'), seccompFilter: join(dir, 'seccomp.bpf'), kernel: join(dir, 'vmlinux'), rootfs: join(dir, 'rootfs.squashfs') }
  : undefined;
const base = { image, kvmPath: process.env.RUNNER_KVM_PATH ?? '/dev/kvm', ...(assets ? { assets } : {}) };

const finish = (report, code) => {
  process.stdout.write(`${JSON.stringify({ check: 'vm-isolation', ...report })}\n`);
  process.exit(code);
};

const capability = firecrackerCapability(base);
if (!capability.available) {
  const known = ['kvm-unavailable', 'assets-missing', 'asset-digest-mismatch', 'invalid-guest-image'];
  if (!known.includes(capability.reason)) finish({ status: 'FAILED', reason: `unexpected capability reason ${String(capability.reason)}` }, 1);
  finish({ status: 'BLOCKED', reason: capability.reason, kvm: capability.kvm, details: capability.details ?? null }, requireKvm ? 1 : 0);
}

const work = mkdtempSync(join(tmpdir(), 'wasla-vm-probe-'));
const artifactPath = join(work, 'probe.py');
writeFileSync(
  artifactPath,
  [
    'import json, os, sys',
    'req = json.load(sys.stdin)',
    'print(json.dumps({"echo": req.get("input"), "uid": os.getuid(), "release": os.uname().release}))',
    '',
  ].join('\n'),
);
const digest = `sha256:${createHash('sha256').update(readFileSync(artifactPath)).digest('hex')}`;
const backend = firecrackerBackend({
  ...base,
  bootArgs: described?.bootArgs,
  interpreters: described?.interpreters ?? [],
  commands: { 'wasla/vm-probe': { artifactPath, interpreter: '/usr/bin/python3' } },
  cgroupParent: process.env.RUNNER_VM_CGROUP_PARENT,
});
const executor = createVMExecutor({ backend, image });
const isolation = {
  risk: 'critical', memoryMb: 256, cpus: 1, pids: 64, network: 'none', networkAllowlist: [],
  filesystem: 'read-only', secrets: [], requiresHumanApproval: true, internalOnly: false, reasons: ['vm probe'],
};
const result = await executor.execute({
  runId: `vm-probe-${Date.now()}`,
  tool: { manifest: { id: 'wasla/vm-probe', source: { digest } }, state: 'available', evidenceIds: [], history: [] },
  isolation,
  capability: 'probe',
  input: { hello: 'vm' },
  timeoutMs: 60_000,
  signal: new AbortController().signal,
});
const vm = result.facts?.vm;
if (!result.ok || result.enforcement?.level !== 'vm' || !vm?.kernel || vm.kernel.guestBootId === vm.kernel.hostBootId) {
  finish({ status: 'FAILED', detail: result.detail, facts: result.facts ?? null }, 1);
}
finish(
  {
    status: 'VERIFIED',
    imageRef: image.imageRef,
    instanceId: vm.instanceId,
    kernel: vm.kernel,
    resources: vm.resources,
    enforcement: result.enforcement,
    output: result.output,
    durationMs: result.durationMs,
  },
  0,
);
