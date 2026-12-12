# Tool plane risk register

| ID | Risk | Impact | Mitigation in place | Owner | Status |
| --- | --- | --- | --- | --- | --- |
| T-1 | Firecracker runs without the `jailer` (no chroot/uid/namespace wrap around the VMM) | a VMM escape lands as the runner user on the host | VMM seccomp (pinned, observed on every thread), `--no-api`, per-run cgroup, no NIC, read-only root disk, runner user unprivileged | Tools; owner decision for root helper | open (ADR 0026) |
| T-2 | KVM on GitHub-hosted runners is a property of the hosted image, not a contract | the isolation proof job could lose its host | the job fails (never skips) with `WASLA_REQUIRE_KVM=1`; self-hosted KVM runner is the fallback | Tools / Ops | open |
| T-3 | Guest kernel and base rootfs come from Firecracker's CI bucket (pinned, not built from source) | upstream bucket changes or disappears | sha256 pins; cache by digest; a rebuild-from-source pipeline is future work | Tools | open |
| T-4 | No production KVM host for the VM runner | `critical` tools refused in any deployment | fail closed; requirements in `INFRA_REQUIREMENTS.md` §4 | Owner (hosting) | BLOCKED (resource) |
| T-5 | Reproducible rootfs depends on the `mksquashfs` version on the build host | a runner image update changes the digest | the build fails closed on mismatch; re-pin is a reviewed change | Tools | open |
| T-6 | `high`/`critical` approvals not wired in the control plane | human-approval tools cannot run at all (safe, not usable) | refusal by default | Tools | open (next batch) |
| T-7 | Namespace sandbox shares the host kernel | kernel exploit escapes `low`–`high` tools | seccomp, cgroups, user namespaces; `critical` goes to VMs only | Tools | accepted by tier policy |
