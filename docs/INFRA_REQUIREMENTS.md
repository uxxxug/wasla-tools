# Runner infrastructure requirements

What the tool runner needs from the host it runs on, what this repository
already enforces in code and CI, and what cannot be delivered without
external infrastructure. Owner: Tools. Status as of 2026-12-12.

The rule behind every item: a runner that cannot enforce the isolation a
tool's risk tier requires **refuses** the run. Nothing here degrades to a
weaker boundary, and nothing runs unsandboxed in production.

## 1. Required isolation per risk tier

Defined in `src/runner/tiers.ts`, enforced by `src/runner/sandbox.ts` and
`src/runner/tiered.ts`, and re-checked by the control plane in production
(`requireEnforcement`).

| Tier | Boundary | seccomp | cgroup v2 limits | Network | Runs today |
| --- | --- | --- | --- | --- | --- |
| low | namespace sandbox (bubblewrap) | required | required in production | none, or allowlist via proxy | yes |
| medium | namespace sandbox | required | required | none, or allowlist via proxy | yes |
| high | namespace sandbox, human approval, internal only | required | required | none, or allowlist via proxy; never host | yes |
| critical | VM / microVM (separate kernel): Firecracker on KVM | required (VMM filter) | required (around the VMM) | none, or allowlist via vsock proxy; never host | **only through a VM runner** (`RUNNER_VM_URL`); refused otherwise |

## 2. Namespace-sandbox runner host (available now)

Everything in this section is exercised on every CI run on `ubuntu-24.04`
(`.github/workflows/ci.yml`), including `scripts/prod-smoke.mjs` against the
built `dist/` with `NODE_ENV=production`.

| Requirement | Why | How to provide it |
| --- | --- | --- |
| Linux x86_64 | the seccomp profile (`seccomp.ts`) is written for the x86_64 syscall table; other architectures get no profile and the sandbox refuses to start in production | x86_64 hosts; an aarch64 table is a code change, not a config |
| `bubblewrap`, `util-linux` (`prlimit`, `taskset`) at `/usr/bin` | sandbox construction and rlimits | distro packages |
| Unprivileged user namespaces | bubblewrap without setuid | Ubuntu 24.04: `kernel.apparmor_restrict_unprivileged_userns=0`, or an AppArmor profile granting `userns` to `/usr/bin/bwrap` (preferred) |
| cgroup v2 unified hierarchy with `memory`, `pids`, `cpu` delegated to the runner user | per-run `memory.max`, `memory.swap.max=0`, `pids.max`, `cpu.max`, `cgroup.kill`, accounting | systemd unit with `Delegate=memory pids cpu io`; set `RUNNER_CGROUP_PARENT` to a sub-directory of the unit's cgroup (the runner process must live in a sibling leaf, e.g. `.../runner`, with runs under `.../runs`) |
| `io` controller delegated as well (recommended; `RUNNER_REQUIRE_IO_LIMITS=1` makes it mandatory) | per-run `io.max` (`rbps`/`wbps`/`riops`/`wiops`, defaults 100 MiB/s, 50 MiB/s, 4000, 2000; `RUNNER_IO_*` to change) on every whole disk behind `/usr`, the interpreter and the snapshot directory, written and read back before the tool starts. Without it runs are degraded: no disk I/O bound, attested `io: false`, reason in `facts.io` | `Delegate=memory pids cpu io` (or `Delegate=yes`); the disks must be real block devices (major ≠ 0) for throttling to apply. tmpfs writes count against `memory.max`, not `io.max` |
| Memory without a cgroup (development only) | `RLIMIT_DATA` counts reserved address space, so the runner measures each interpreter's own reservation at start (`rlimit.ts`; Node 26 reserves ~576 MiB) and sets `memoryMb` + that; an approximation per process, never accepted in production or for medium+ tiers | nothing to configure |
| No swap for run cgroups | `memory.max` must be a real bound | `memory.swap.max=0` is written per run; nothing to configure |
| Runner token, commands file | authenticated `/v1/execute`; no free-form command | `RUNNER_TOKEN` (>= 16 chars, from the secret store), `RUNNER_COMMANDS_FILE` |
| Secrets as `RUNNER_SECRET_<NAME>` | only the names in a profile are injected; values are redacted from details and output | secret store → runner environment; never in the commands file |

The runner refuses to start in production when bubblewrap, a seccomp
profile or a usable cgroup delegation is missing (fail closed with the
probe's reason).

## 3. Egress

No sandboxed tool has a network interface other than its own loopback.
`egress-allowlist` tools reach the outside only through the runner's CONNECT
proxy (`src/runner/egress.ts`):

- exact `host:port` match against the profile's allowlist (default port 443,
  no wildcards, no IP literals, https only);
- names are resolved by the runner; a name resolving to any loopback,
  RFC 1918, link-local/cloud-metadata, CGNAT, ULA, multicast or reserved
  address is refused;
- every decision (allowed/denied, address, bytes) is returned as execution
  evidence.

Host requirement: the runner host itself needs outbound DNS and HTTPS to the
allowlisted destinations. If the organisation mandates a central egress
proxy, put it upstream of the runner host (network policy); the runner's
proxy stays the per-tool enforcement point. `RUNNER_EGRESS=0` disables the
proxy, after which every `egress-allowlist` tool is refused.

## 4. VM runner host for critical tools

A `critical` tool (privileged request, critical vulnerability, ...) needs a
separate kernel. Without a VM runner, `critical` tools are refused with
`critical-risk tools require a VM runner and none is configured`.

**Status 2026-12-12 — implemented, and real isolation is proven in CI on a
KVM host.** `src/runner/vm/firecracker.ts` boots one fresh Firecracker
microVM per execution and destroys it; `src/runner/vm/main.ts` is the VM
runner process; the CI job `vm isolation (KVM, Firecracker microVM)` runs on
GitHub-hosted `ubuntu-24.04`, which exposes `/dev/kvm`, and boots real VMs
for every PR (`tests/runner-firecracker.kvm.test.ts`, `npm run vm:probe` must
say `VERIFIED`). Decision record: [ADR 0026](ADR-0026-firecracker-vm-runner.md).
What is still external is a **production** KVM host.

| Item | Requirement | Status |
| --- | --- | --- |
| Host | x86_64 with `/dev/kvm` read/write for the runner user (bare metal, or nested virtualisation: AWS `*.metal`, GCP/Azure nested-virt-capable sizes) | CI: available (GitHub-hosted). Production: **not provisioned** — owner decision |
| KVM access | udev rule or group membership so the runner user can open `/dev/kvm` (CI: `KERNEL=="kvm", GROUP="kvm", MODE="0666"`; production: add the runner user to `kvm`, mode 0660) | done in CI |
| VMM | Firecracker v1.18.0, sha256-pinned in `guest/IMAGE.json`; started `--no-api` with its upstream seccomp filter compiled at build time (pinned `seccomp.bpf`) | implemented, verified per run |
| Guest | pinned kernel 6.1.188 + Ubuntu 24.04 squashfs with WASLA init/agent, rebuilt reproducibly by `guest/build.sh` (needs `squashfs-tools`, `sudo` for unsquashfs/mksquashfs, network to the pinned URLs once); output dir becomes `RUNNER_GUEST_DIR` | implemented; CI builds twice and compares bytes |
| Pins | `RUNNER_GUEST_IMAGE_REF`, `RUNNER_GUEST_{KERNEL,ROOTFS,VMM,SECCOMP}_DIGEST` from the deployment's secret/config store; must equal `image.json` and the files, or the runner does not start | implemented |
| One VM per run | job on a read-only virtio disk, result on a second disk, no shared FS, no NIC, read-only root; VMM killed and its process, cgroup leaf and work dir verified gone before `destroyed: true` | implemented, tested on KVM |
| Limits | vCPU and memory from the profile (min 128 MiB, ceilings 4 vCPU / 4096 MiB); host cgroup leaf per VMM (`RUNNER_VM_CGROUP_PARENT`, memory = guest + 256 MiB, pids = vCPUs + 32, cpu); in-guest cgroup v2 leaf around the tool (`memory.max` = guest memory − 96 MiB, `memory.swap.max` 0, `memory.oom.group` 1, `pids.max`, the effective process limit) plus `RLIMIT_NPROC` at `pids.max` + 8 as a per-uid backstop, read back and attested; optional virtio rate limiters | implemented, tested on KVM (memory overrun OOM-killed in ~2 s, CPU, fork bomb held by guest `pids.max`, counted in `pids.events`); cgroup required in production |
| Timeout | `timeoutMs` is the whole budget including boot (min 5000 ms); the tool gets `timeoutMs - 3000` inside the guest; host SIGKILL + `cgroup.kill` at `timeoutMs` | implemented, tested on KVM |
| Network | none by default; `egress-allowlist` via guest relay → vsock → the host CONNECT proxy (`RUNNER_VM_EGRESS=1`), same allowlist and public-address rules as §3 | implemented, tested on KVM |
| Attestation | `level: vm`, pinned digests, seccomp on every VMM thread, cgroup limits read back, guest boot id ≠ host boot id, guest CPUs/memory match; the tier router and control plane discard anything weaker | implemented |
| Secrets | `critical` profiles carry no secrets (policy withholds them); the VM runner refuses any request with secrets | by design |
| VMM jail | rootless: `bwrap` (`RUNNER_VM_BWRAP`, default `/usr/bin/bwrap`) gives the VMM new user/mount/PID/net/IPC/UTS/cgroup namespaces, no capabilities, an empty root with only the pinned assets (ro), the run's work dir and `/dev/kvm`; namespaces observed per run; needs unprivileged user namespaces (same host setting as §3) | implemented, required in production, tested on KVM |
| Jailer | Firecracker's root `jailer` (chroot + dedicated uid on top of namespaces) needs a root helper; not used | residual risk (reduced by the rootless jail) — owner decision |
| Hosting the VM runner | a host/VM with KVM running `node dist/runner/vm/main.js`, bound to loopback (default `127.0.0.1:9200`; production refuses a non-loopback `RUNNER_HOST`, see below), reachable only from the sandbox runner | not deployed |

Transport between runners (both serve plain HTTP with a bearer token):
production binds both runners to loopback only (`RUNNER_HOST` outside
127.0.0.0/8, `::1`, `localhost` is refused at start, `src/runner/http.ts`
`runnerListenAddress`), and the production client refuses an `http://` runner
URL that is not loopback (`runnerUrlTransportGap`, #43). A VM runner on
another host is therefore reached as `https://…` through a TLS terminator on
the VM runner host in front of the loopback bind. Plain HTTP over a "private
network" is refused at both ends. Whether that link also needs mTLS (client
certificates) is an **owner decision**, not taken here.

Wiring: set `RUNNER_VM_URL` and `RUNNER_VM_TOKEN` on the sandbox runner
(`src/runner/main.ts`). The tier router sends `critical` tools there and only
there; consumers (Core, products) never call either runner directly — they
call the control plane.

## 5. Control plane

Every entry point (control plane, runner, VM runner) needs an explicit posture:
`WASLA_TOOLS_ENV=production` (or the legacy `NODE_ENV=production` /
`RUNNER_PRODUCTION=1`, read as production). Unset, `WASLA_TOOLS_ENV=development`
together with a production signal, or any other value: the process refuses to
start (`src/posture.ts`, `scripts/posture-smoke.mjs` in CI). Development is never
the silent default.

| Requirement | Why |
| --- | --- |
| `NODE_ENV=production` on the control plane | runs are verified only if the runner's attested enforcement meets the tool's tier |
| `RUNNER_URL`, `RUNNER_TOKEN` | the control plane never executes tools itself |
| `CORE_URL` (https) reachable from the control plane | every run is bound to a Core principal via `GET /v1/sessions/current`; production refuses to start without it |
| Core with `POST /v1/tools/access/check` (wasla-core PR #130, ADR 0033) | `tools.execute` / `tools.approve` are decided by Core per request; production refuses to start without it, and a Core without the route refuses every run (404 ⇒ 503) |
| Durable `STATE_DIR` on a local disk with `fsync` | audit log, kill-switch state and approvals live there; a broken audit chain stops the plane from starting; production refuses to start without it |
| Runner in production posture (`NODE_ENV=production` or `RUNNER_PRODUCTION=1`) | a production plane checks the runner's capabilities before each dispatch and refuses a runner that is not in production posture or lacks the tier's boundary |
| Network path control plane → runner only | the runner port must not be reachable from tools or the internet |
