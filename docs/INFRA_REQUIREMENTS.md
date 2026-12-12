# Runner infrastructure requirements

What the tool runner needs from the host it runs on, what this repository
already enforces in code and CI, and what cannot be delivered without
external infrastructure. Owner: Tools. Status as of 2026-12-11.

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
| critical | VM / microVM (separate kernel) | required | required | none, or allowlist via proxy; never host | **refused until a VM runner is configured** |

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

## 4. VM runner host for critical tools (external infrastructure — not available)

A `critical` tool (privileged request, critical vulnerability, ...) needs a
separate kernel. Until this exists, `critical` tools are refused with
`critical-risk tools require a VM runner and none is configured`.

**Status 2026-12-12 — the contract exists, the real-isolation proof is BLOCKED.**
`src/runner/vm/` now defines the request/response contract, job lifecycle,
digest-pinned guest image, attestation shape and verification, the backend
interface and a Firecracker skeleton that refuses when `/dev/kvm` is absent or
the execution path is not implemented. `src/runner/vm/main.ts` refuses to start
in either case. None of this proves real isolation: there is no KVM host in CI,
no Firecracker execution path in this repository, and `scripts/vm-probe.mjs`
therefore reports `BLOCKED` and fails if availability is ever claimed without
evidence. The items below are requirements, not completed work.

| Item | Requirement | Status |
| --- | --- | --- |
| Host | bare-metal or nested-virtualisation-capable x86_64 instances with `/dev/kvm` (e.g. AWS `*.metal`, GCP with nested virtualisation enabled) | BLOCKED — not provisioned |
| VMM | Firecracker (preferred) or Cloud Hypervisor; or gVisor (`runsc`, KVM platform) as a weaker alternative accepted only with an ADR | skeleton only; execution BLOCKED |
| Guest | minimal pinned kernel + rootfs image, digests recorded; one fresh microVM per run, destroyed after | digest-pinned metadata enforced; no image built |
| Runner API | the same `/v1/execute` protocol as `src/runner/http.ts` (token auth, `expectedDigest`, isolation profile, timeout), so `src/runner/client.ts` talks to it unchanged | contract and startup refusal implemented; no live backend |
| Attestation | every result must carry `enforcement: { level: "vm", seccomp: <digest>, cgroup: true, network: none-or-egress-proxy }`; the tier router discards any result whose attested level is below `vm` | shape and verification implemented; no real attestation produced |
| Artifact binding | the VM runner must apply the same rule as the local runner: hash the reviewed artifact, copy the verified bytes into the guest, execute only that copy | contract requires attested digest = reviewed = measured; execution BLOCKED |
| Network | guest gets no NIC by default; egress through the same allowlist proxy design on the host side (vsock or tap with host firewall) | attestation refuses any decision outside the allowlist or denied; host-side proxy not implemented |
| Limits | vCPU and memory sized from the profile; host-side cgroup around the VMM process | attestation requires seccomp and cgroup; enforcement not implemented |
| Secrets | injected per run over vsock or the API, never baked into images | not implemented |

Wiring once it exists: set `RUNNER_VM_URL` and `RUNNER_VM_TOKEN` on the
runner. Nothing else changes; the tier router starts sending `critical`
tools there.

## 5. Control plane

| Requirement | Why |
| --- | --- |
| `NODE_ENV=production` on the control plane | runs are verified only if the runner's attested enforcement meets the tool's tier |
| `RUNNER_URL`, `RUNNER_TOKEN` | the control plane never executes tools itself |
| `CORE_URL` (https) reachable from the control plane | every run is bound to a Core principal via `GET /v1/sessions/current`; production refuses to start without it |
| Network path control plane → runner only | the runner port must not be reachable from tools or the internet |
