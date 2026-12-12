/**
 * VM runner process entry point.
 *
 * Runs the same authenticated `/v1/execute` surface (`runner/http.ts`) over the
 * Firecracker backend (`runner/vm/firecracker.ts`), for deployment on a KVM
 * host. Configuration is out of band:
 *
 * | Variable | Meaning |
 * | --- | --- |
 * | `RUNNER_TOKEN` | bearer token (>= 16 chars); required |
 * | `RUNNER_GUEST_IMAGE_REF` | immutable reference the guest image digests belong to; required |
 * | `RUNNER_GUEST_KERNEL_DIGEST` | `sha256:` digest of the guest kernel; required |
 * | `RUNNER_GUEST_ROOTFS_DIGEST` | `sha256:` digest of the guest rootfs; required |
 * | `RUNNER_GUEST_VMM_DIGEST` | `sha256:` digest of the pinned Firecracker binary; required |
 * | `RUNNER_KVM_PATH` | KVM device to probe; default `/dev/kvm` |
 * | `RUNNER_PORT` / `RUNNER_HOST` | listen address; default `127.0.0.1:9200` |
 *
 * It refuses to start when the guest image is not fully digest-pinned or when
 * the backend is unavailable (no KVM device, or the execution path is not
 * implemented). A VM runner that cannot boot a real microVM must not listen:
 * the control plane would otherwise route `critical` tools to a process that
 * cannot isolate them.
 */

import { createRunnerServer } from '../http.js';
import { createVMExecutor } from './backend.js';
import { type GuestImage } from './contracts.js';
import { firecrackerBackend, firecrackerCapability } from './firecracker.js';

export function vmRunnerFromEnv(env: NodeJS.ProcessEnv = process.env) {
  const token = env.RUNNER_TOKEN ?? '';
  if (token.length < 16) throw new Error('runner token must be set and at least 16 characters');
  const image: GuestImage = {
    backend: 'firecracker',
    imageRef: env.RUNNER_GUEST_IMAGE_REF ?? '',
    kernelDigest: env.RUNNER_GUEST_KERNEL_DIGEST ?? '',
    rootfsDigest: env.RUNNER_GUEST_ROOTFS_DIGEST ?? '',
    vmmDigest: env.RUNNER_GUEST_VMM_DIGEST ?? '',
  };
  const capabilities = firecrackerCapability({ image, kvmPath: env.RUNNER_KVM_PATH });
  if (!capabilities.available) {
    const details = capabilities.details ? `: ${capabilities.details}` : '';
    throw new Error(`vm runner refused to start: ${capabilities.reason ?? 'unavailable'}${details}`);
  }
  const backend = firecrackerBackend({ image, kvmPath: env.RUNNER_KVM_PATH });
  const { server } = createRunnerServer({ token, executor: createVMExecutor({ backend, image }) });
  return { server, backend, capability: capabilities };
}

const isMain = process.argv[1]?.endsWith('runner/vm/main.js') || process.argv[1]?.endsWith('runner/vm/main.ts');
if (isMain) {
  let started: ReturnType<typeof vmRunnerFromEnv>;
  try {
    started = vmRunnerFromEnv();
  } catch (error) {
    process.stderr.write(`${JSON.stringify({ msg: 'vm runner refused to start', error: (error as Error).message })}\n`);
    process.exit(1);
  }
  const port = Number(process.env.RUNNER_PORT ?? 9200);
  const host = process.env.RUNNER_HOST ?? '127.0.0.1';
  started.server.listen(port, host, () => {
    process.stdout.write(`${JSON.stringify({ msg: 'vm runner listening', host, port, backend: started.backend.name })}\n`);
  });
}
