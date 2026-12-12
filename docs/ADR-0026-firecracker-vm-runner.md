# ADR 0026 — Firecracker microVMs on KVM for critical tools

**Status:** accepted for implementation (Tools track); hosting of a production KVM fleet still needs an owner decision (see §Consequences)
**Date:** 2026-12-12
**Deciders:** Tools track; owner decision on record: "critical tools need VM/microVM with real kernel isolation; containers are not VMs; fail closed without required isolation; never downgrade isolation for fake success"
**Related:** ADR 0025 (tool plane placement), `docs/INFRA_REQUIREMENTS.md` §4, `src/runner/vm/`

## Context

`critical` tools (privileged requests, critical vulnerabilities) must run behind a
separate kernel. Until this ADR the repository had the VM contract, attestation gate
and a Firecracker skeleton that always refused (PR #19). The open question was whether
a real KVM host exists at all. A feasibility probe (branch `probe/kvm-firecracker`,
run [49000637313](https://github.com/uxxxug/wasla-tools/actions/runs/49000637313))
showed that GitHub-hosted `ubuntu-24.04` runners for this public repository expose
`/dev/kvm` (AMD SVM, 4 vCPU, 16 GB, host kernel 7.0.0-azure) and boot a Firecracker
guest in about 1.3 s once the device is opened to the runner user.

## Decision

1. **VMM: Firecracker v1.18.0**, pinned by tarball and binary sha256, started with
   `--no-api --config-file` (no API socket at all) and its upstream default seccomp
   filter compiled at build time with the release's `seccompiler-bin` (output
   deterministic, pinned). Cloud Hypervisor and gVisor were considered; gVisor is not a
   separate guest kernel on the KVM platform in the sense the owner decision requires,
   and Cloud Hypervisor offers nothing this use needs that Firecracker lacks, while
   Firecracker's smaller device model and no-API mode reduce surface.
2. **Guest: pinned Firecracker CI kernel 6.1.188 + Ubuntu 24.04 squashfs**, rebuilt
   reproducibly by `guest/build.sh` with the WASLA init and agent added. Every input
   and output is digest-checked against `guest/IMAGE.json`; the rootfs digest is the
   digest of a fresh rebuild (CI builds twice and compares bytes). The root is a
   read-only squashfs; `/run`, `/tmp` and `/workspace` are size-capped tmpfs.
3. **One fresh microVM per execution, destroyed after.** The job (artifact bytes,
   input, limits) goes in on a read-only virtio block device, the result comes back on
   a second one; no shared filesystem, no NIC. The host verifies the VMM process is
   gone, its cgroup leaf removed and the work directory deleted before attesting
   `destroyed: true`.
4. **Attestation is checked by the host, not trusted from the guest**: pinned digests
   re-hashed for every run; the VMM's seccomp observed on every thread from
   `/proc/<pid>/task/*/status`; inside the guest the tool runs in its own cgroup v2
   leaf (`memory.max` = guest memory − 96 MiB, no swap, `memory.oom.group`, `pids.max`)
   with the agent outside it, so an overrun is OOM-killed and reported instead of
   livelocking the guest; the limits are read back and checked; host cgroup v2 limits (memory = guest + 256 MiB
   overhead, pids, cpu) written and read back; the guest's boot id must differ from
   the host's, the guest's CPU count and MemTotal must match the configured VM.
5. **Egress** only for `egress-allowlist` tools: a guest relay on `127.0.0.1:3128`
   forwards over vsock to the host's existing CONNECT allowlist proxy
   (`src/runner/egress.ts`) on the VMM's vsock UDS. No tap device is ever created.
6. **Fail closed**: no KVM, missing or tampered assets, digest mismatch, no cgroup
   delegation in production, or any attestation gap ⇒ the run is refused or its result
   discarded. Nothing falls back to the namespace sandbox.

## Residual risks (accepted, tracked in `docs/RISK_REGISTER.md`)

- **No root jailer.** Firecracker's `jailer` (chroot + dedicated uid) needs a root
  helper and is not used. Instead the VMM is launched through a rootless bwrap jail:
  new user, mount, PID, network, IPC, UTS and cgroup namespaces, all capabilities
  dropped, an empty root holding only the pinned assets (read-only), the run's work
  directory and `/dev/kvm`. The host observes the VMM's namespaces on every run and
  fails it if the jail is missing or shares any; production refuses to run without
  it. A VMM escape lands as the runner's uid inside that jail. Adding the root jailer
  (dedicated uid) remains an owner decision.
- **CI host is a hosted runner**: KVM on GitHub-hosted runners is a property of the
  hosted image, not a contract. The CI job fails (not skips) if it disappears.
- **Guest kernel and base rootfs come from Firecracker's CI bucket**, pinned by digest
  but not built here from source.

## Consequences

- `critical` tools can run for real when the VM runner (`src/runner/vm/main.ts`) is
  deployed on a KVM host and `RUNNER_VM_URL` / `RUNNER_VM_TOKEN` are set on the
  sandbox runner. The real-isolation proof runs on every PR in the
  `vm isolation (KVM, Firecracker microVM)` CI job.
- A production KVM host (bare metal or nested virtualisation) is still external
  infrastructure: owner decision on provider and on adding the jailer.
