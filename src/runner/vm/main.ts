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
 * | `RUNNER_GUEST_SECCOMP_DIGEST` | `sha256:` digest of the compiled VMM seccomp filter; required |
 * | `RUNNER_GUEST_DIR` | directory produced by `guest/build.sh` (`firecracker`, `seccomp.bpf`, `vmlinux`, `rootfs.squashfs`, `image.json`); required |
 * | `RUNNER_VM_COMMANDS_FILE` | JSON `{ "<tool id>": { "artifactPath", "interpreter"?, "args"? } }`; required |
 * | `RUNNER_VM_CGROUP_PARENT` | delegated cgroup v2 directory; a leaf per run holds the VMM; required in production |
 * | `RUNNER_VM_EGRESS` | `1` enables the host-side egress allowlist proxy over vsock |
 * | `RUNNER_VM_WORK_DIR` | parent of per-run work directories (default `<tmp>/wasla-vm`) |
 * | `RUNNER_KVM_PATH` | KVM device to probe; default `/dev/kvm` |
 * | `RUNNER_VM_BWRAP` | bubblewrap used to jail the VMM (new user/mount/PID/net/IPC/UTS/cgroup namespaces); default `/usr/bin/bwrap`. The jail is always on; the runner refuses to start if it cannot be built |
 * | `WASLA_TOOLS_ENV` | `production` or `development`, required unless `NODE_ENV=production`/`RUNNER_PRODUCTION=1` (then production); contradictions refused (`src/posture.ts`) |
 * | `RUNNER_PORT` / `RUNNER_HOST` | listen address; default `127.0.0.1:9200`; production refuses a non-loopback host (`runnerListenAddress`) |
 *
 * The digests in the environment are the deployment's pins; `image.json` in
 * the guest directory must agree with them, and every file must hash to its
 * pin, or the runner refuses to start. It also refuses when there is no KVM
 * device. A VM runner that cannot boot a verified microVM must not listen:
 * the control plane would otherwise route `critical` tools to a process that
 * cannot isolate them.
 */

import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { createRunnerServer, runnerListenAddress } from '../http.js';
import { createVMExecutor } from './backend.js';
import { type GuestImage } from './contracts.js';
import { type FirecrackerAssets, type VMCommand, firecrackerBackend, firecrackerCapability, probeVmmJail } from './firecracker.js';
import { postureFromEnv } from '../../posture.js';

interface GuestDirDescription {
  image: GuestImage;
  bootArgs?: string;
  interpreters?: string[];
}

export function vmRunnerFromEnv(env: NodeJS.ProcessEnv = process.env) {
  const token = env.RUNNER_TOKEN ?? '';
  if (token.length < 16) throw new Error('runner token must be set and at least 16 characters');
  const image: GuestImage = {
    backend: 'firecracker',
    imageRef: env.RUNNER_GUEST_IMAGE_REF ?? '',
    kernelDigest: env.RUNNER_GUEST_KERNEL_DIGEST ?? '',
    rootfsDigest: env.RUNNER_GUEST_ROOTFS_DIGEST ?? '',
    vmmDigest: env.RUNNER_GUEST_VMM_DIGEST ?? '',
    vmmSeccompDigest: env.RUNNER_GUEST_SECCOMP_DIGEST ?? '',
  };
  const production = postureFromEnv(env) === 'production';
  const listen = runnerListenAddress(env, 9200, production);
  const dir = env.RUNNER_GUEST_DIR;
  let assets: FirecrackerAssets | undefined;
  let description: GuestDirDescription | undefined;
  if (dir) {
    assets = {
      firecracker: join(dir, 'firecracker'),
      seccompFilter: join(dir, 'seccomp.bpf'),
      kernel: join(dir, 'vmlinux'),
      rootfs: join(dir, 'rootfs.squashfs'),
    };
    const described = join(dir, 'image.json');
    if (existsSync(described)) description = JSON.parse(readFileSync(described, 'utf8')) as GuestDirDescription;
  }
  const vmmJail = { bwrapPath: env.RUNNER_VM_BWRAP ?? '/usr/bin/bwrap' };
  const base = { image, kvmPath: env.RUNNER_KVM_PATH, vmmJail, ...(assets ? { assets } : {}) };
  const capability = firecrackerCapability(base);
  if (!capability.available) {
    const details = capability.details ? `: ${capability.details}` : '';
    throw new Error(`vm runner refused to start: ${capability.reason ?? 'unavailable'}${details}`);
  }
  const jail = probeVmmJail({ vmmJail });
  if (!jail.ok) throw new Error(`vm runner refused to start: vmm-jail-unavailable: ${jail.reason}`);
  if (!description) throw new Error('vm runner refused to start: RUNNER_GUEST_DIR has no image.json (guest/build.sh output)');
  for (const field of ['imageRef', 'kernelDigest', 'rootfsDigest', 'vmmDigest', 'vmmSeccompDigest'] as const) {
    if (description.image?.[field] !== image[field]) {
      throw new Error(`vm runner refused to start: image.json ${field} does not match the deployment pin`);
    }
  }
  const commandsFile = env.RUNNER_VM_COMMANDS_FILE;
  if (!commandsFile) throw new Error('vm runner refused to start: RUNNER_VM_COMMANDS_FILE is required');
  const commands = JSON.parse(readFileSync(commandsFile, 'utf8')) as Record<string, VMCommand>;
  const backend = firecrackerBackend({
    ...base,
    bootArgs: description.bootArgs,
    interpreters: description.interpreters ?? [],
    commands,
    production,
    cgroupParent: env.RUNNER_VM_CGROUP_PARENT,
    workRoot: env.RUNNER_VM_WORK_DIR,
    egress: { enabled: env.RUNNER_VM_EGRESS === '1' },
  });
  if (production && !env.RUNNER_VM_CGROUP_PARENT) throw new Error('vm runner refused to start: RUNNER_VM_CGROUP_PARENT is required in production');
  const executor = createVMExecutor({ backend, image });
  const { server } = createRunnerServer({
    token,
    executor,
    capabilities: async () => ({ ...(await executor.capabilities()), production }),
    // Engaging SIGKILLs every live microVM (and its cgroup) at once, in
    // addition to aborting each tracked execution.
    onKillSwitch: (engaged: boolean) => {
      if (engaged) backend.killAll();
    },
  });
  return { server, backend, capability, production, listen };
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
  const { host, port } = started.listen;
  started.server.listen(port, host, () => {
    process.stdout.write(`${JSON.stringify({ msg: 'vm runner listening', host, port, backend: started.backend.name })}\n`);
  });
}
