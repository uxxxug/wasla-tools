// VM isolation probe for CI: the contract and refusal paths run everywhere,
// while a real-isolation claim stays BLOCKED until a KVM host boots a real
// Firecracker microVM. The probe talks to the built backend, not a test double.
//
// It fails if the backend reports itself available: this repository has no
// Firecracker execution path, so an available claim without a real VM would be
// exactly the kind of unevidenced success the tool plane forbids.
import { firecrackerCapability } from '../dist/runner/vm/firecracker.js';

const sha256 = (char) => `sha256:${char.repeat(64)}`;
const image = {
  backend: 'firecracker',
  imageRef: `registry.example/wasla/guest@sha256:${'e'.repeat(64)}`,
  kernelDigest: sha256('1'),
  rootfsDigest: sha256('2'),
  vmmDigest: sha256('3'),
};

const capability = firecrackerCapability({ image, kvmPath: process.env.RUNNER_KVM_PATH ?? '/dev/kvm' });
const report = {
  check: 'vm-isolation',
  status: capability.available ? 'AVAILABLE' : 'BLOCKED',
  reason: capability.reason ?? null,
  kvm: capability.kvm,
  details: capability.details ?? null,
};
process.stdout.write(`${JSON.stringify(report)}\n`);

if (capability.available) {
  process.stderr.write('vm isolation reported AVAILABLE without a proven KVM-backed execution path; refusing the claim\n');
  process.exit(1);
}
if (capability.reason !== 'kvm-unavailable' && capability.reason !== 'execution-not-implemented') {
  process.stderr.write(`unexpected vm capability reason: ${String(capability.reason)}\n`);
  process.exit(1);
}
