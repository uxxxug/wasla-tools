# Tool plane execution log

Newest first. Every entry links the PR and the CI run it was verified by.
Earlier history (PR #1–#18) is in the git log; this log starts with the VM work.

## 2026-12-12 — Real Firecracker microVM isolation (PR #20)

- Feasibility first: a temporary branch `probe/kvm-firecracker` (not merged, deleted
  after this batch) showed GitHub-hosted `ubuntu-24.04` exposes `/dev/kvm` and boots
  Firecracker v1.18.0 with guest kernel 6.1.188 in ~1.3 s
  ([run 49000637313](https://github.com/uxxxug/wasla-tools/actions/runs/49000637313)).
- Implemented `src/runner/vm/firecracker.ts` (real backend), `guest-protocol.ts`,
  `main.ts` (VM runner), `guest/` (pinned, reproducible image), attestation of guest
  kernel boot id and VM resources, CI job `vm isolation (KVM, Firecracker microVM)`.
- First CI run learned the reproducible rootfs digest
  ([run 49002196924](https://github.com/uxxxug/wasla-tools/actions/runs/49002196924)),
  pinned in `guest/IMAGE.json`; the next run booted real VMs and passed most KVM tests,
  surfacing three test-side issues (kernel release string `6.1.188+`, default 5 s test
  timeout, read-only copy in the tamper test) that were fixed
  ([run 49002360961](https://github.com/uxxxug/wasla-tools/actions/runs/49002360961)).
- Memory containment failed on real KVM
  ([run 49002977552](https://github.com/uxxxug/wasla-tools/actions/runs/49002977552),
  job `vm isolation`): 400 MiB in a 256 MiB guest hit the 60 s deadline. Cause: no
  swap and the tool sharing the guest's root cgroup with the agent, so the guest
  livelocked evicting squashfs-backed pages; the guest's own deadline never fired. Fix:
  tool in an in-guest cgroup v2 leaf with `memory.max` below guest RAM, limits read
  back and attested; the OOM kill now stops the tool in ~2 s
  ([run 49041185696](https://github.com/uxxxug/wasla-tools/actions/runs/49041185696)).
- Added real-KVM tests: CPU overrun, fork bomb, hostile tool (devices, cgroup limits,
  agent, root, vsock, network, mounts, environment), VMM crash (SIGSEGV, SIGKILL); and
  no-KVM tests that drive the real post-run path with a stand-in VMM (replayed,
  unbound, unconfined, OOM, NIC, crash, no result).
- Review finding: the VMM ran in the host's namespaces; it now runs in a rootless
  bwrap jail (required in production, observed per run).
- Result: see PR #20 for the final green run and merge commit.

## 2026-12-12 — VM control-plane contract (PR #19)

- VM request/lifecycle/attestation contracts and an honest refusing Firecracker
  skeleton; main CI [run 48998179166](https://github.com/uxxxug/wasla-tools/actions/runs/48998179166).
