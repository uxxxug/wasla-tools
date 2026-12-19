# @wasla/tool-plane

Control plane for ingesting and operating externally sourced tools, built to
`WASLA_ENGINEERING_MANDATE` §5–§9. It owns the registry, the ingestion adapters,
the isolation policy, the planner and the evidence ledger. It does **not**
execute tools and does not announce success without evidence.

```bash
npm ci
npm run typecheck
npm test          # 395 tests; real-KVM and cgroup-delegation tests skip without /dev/kvm or a delegated cgroup (CI runs them)
npm run test:kvm  # real Firecracker microVMs (needs /dev/kvm, RUNNER_GUEST_DIR, RUNNER_VM_CGROUP_PARENT)
npm run check:docs
eval "$(scripts/s3-objectlock-local.sh start)" && WASLA_REQUIRE_S3=1 npx vitest run tests/evidence-store-s3.test.ts  # local S3 Object Lock server
```

## Why it exists

Nothing in the six Wasla repositories implements tool ingestion. Importing a
project's files, or a green CI run, is not proof that a tool is reviewed, pinned,
isolated or runnable. This package makes the difference structural: a tool is
`accepted` after a scan and `available` only after a health check evidenced
against the reviewed artifact digest.

## Documents

| Document | What it decides |
| --- | --- |
| [`docs/TOOL_PLANE.md`](docs/TOOL_PLANE.md) | Architecture, module map, lifecycle, isolation, threats, what is untested |
| [`docs/ADR-0025-tool-plane-placement.md`](docs/ADR-0025-tool-plane-placement.md) | Why the plane lives outside Core, and what was rejected |
| [`docs/INGESTION_RUNBOOK.md`](docs/INGESTION_RUNBOOK.md) | Step-by-step ingestion with the evidence each step must produce |
| [`docs/LANDING_PLAN.md`](docs/LANDING_PLAN.md) | Which files land in which repository, in what order |
| [`docs/INFRA_REQUIREMENTS.md`](docs/INFRA_REQUIREMENTS.md) | Runner host requirements: cgroup v2 delegation, user namespaces, egress, and the VM runner host critical tools need |
| [`docs/ADR-0026-firecracker-vm-runner.md`](docs/ADR-0026-firecracker-vm-runner.md) | Firecracker microVMs on KVM for critical tools; pinned guest; residual risks |
| [`docs/ROADMAP.md`](docs/ROADMAP.md) | What is done, in progress and next for the tool plane |
| [`docs/EXECUTION_LOG.md`](docs/EXECUTION_LOG.md) | Dated record of merged batches with PRs and CI runs |
| [`docs/RISK_REGISTER.md`](docs/RISK_REGISTER.md) | Open risks, owner, mitigation and status |
| [`docs/EVIDENCE_STORAGE.md`](docs/EVIDENCE_STORAGE.md) | Evidence/audit storage to two independent destinations (WASLA host + S3 Object Lock WORM); health, keys, retention configuration without a default |

## Layout

```
src/contracts.ts        types: manifests, capability contracts, plans, runs
src/evidence.ts         append-only hash-chained ledger; no boolean success
src/policy.ts           risk classification and least-privilege isolation
src/registry.ts         lifecycle state machine and discrepancy reporting
src/adapters/index.ts   8 adapters: OCI, WASM, CLI, npm, PyPI, MCP, OpenAPI, connector
src/orchestrator.ts     plan by capability contract, validate, run, cancel, record
src/audit.ts            central append-only hash-chained audit log of control decisions
src/control.ts          kill switch and human approvals (bound, expiring, single use)
src/server.ts           authenticated HTTP surface; execution refused without a runner
src/validate.ts         manifest gate (contract + cross-field rules)
src/store.ts            atomic state snapshot; verified restore
src/evidence-store/     evidence/audit objects to two destinations: WASLA host dir + S3 Object Lock (WORM); per-destination receipts and health
src/runner/local.ts     real local executor: hard timeout, scrubbed env, output cap
src/runner/http.ts      authenticated runner endpoint
src/runner/sandbox.ts   bubblewrap sandbox runner: namespaces, seccomp, cgroups, egress proxy
src/runner/seccomp.ts   custom seccomp deny-list with a closed tail (unreviewed syscall numbers ENOSYS), cBPF for bwrap --seccomp
src/runner/cgroup.ts    per-run cgroup v2 limits/accounting (memory, pids, cpu, io.max), fail-closed probe
src/runner/rlimit.ts    RLIMIT_DATA without a cgroup: memoryMb + measured interpreter reservation
src/runner/egress.ts    CONNECT proxy enforcing the egress allowlist (public addresses only)
src/runner/tiers.ts     required isolation per risk tier; attestation gap check
src/runner/tiered.ts    routes critical tools to a VM runner or refuses
src/runner/client.ts    HTTP client for a runner's /v1/execute
src/runner/vm/contracts.ts    VM request/response, job lifecycle, pinned guest image, attestation shape
src/runner/vm/attestation.ts  verifies a VM attestation against the request and pinned image
src/runner/vm/backend.ts      VMBackend interface and the fail-closed VM executor
src/runner/vm/firecracker.ts  Firecracker backend: one fresh microVM per run on KVM, destroyed and attested
src/runner/vm/guest-protocol.ts  job/result disk framing shared with the guest agent
src/runner/vm/main.ts         VM runner entry point; refuses to start without KVM and pinned assets
guest/IMAGE.json        pinned Firecracker, seccomp, kernel, base rootfs and rebuilt rootfs digests
guest/build.sh          reproducible guest build; every input and output digest-checked
guest/rootfs/           guest init (PID 1) and agent (runs one tool, reports, resets the VM)
scripts/prod-smoke.mjs  production-like smoke of the built runner (CI)
scripts/vm-probe.mjs    VM isolation probe: VERIFIED only after a real boot passes attestation; else BLOCKED
scripts/check-docs.mjs  doc gate: every module documented, every doc linked
schemas/                tool-manifest/tool-record v1, vendored from Core with PIN.json
```

## Where this lives

This repository is the control plane. The contracts it consumes — the manifest
and the record — are owned by CORE (`uxxxug/wasla-core`, `contracts/tools/`,
ADR 0025) and vendored here byte for byte with `schemas/PIN.json`. CORE owns the
contract; this repository owns the machinery. Nothing here is deployed. A local
runner exists and is exercised end to end, but it is a development executor, not
a security sandbox, so no isolation claim in these documents rests on a live
sandbox.

## Status

Prototype (395 tests including the environment-gated real-KVM ones, typecheck + build clean). Not deployed, no real scan
performed. The bubblewrap runner enforces namespaces, a custom seccomp profile,
per-run cgroup v2 limits and an egress allowlist proxy, all exercised in CI on
ubuntu-24.04 (Node 26.15.0 in every job) and a production-mode smoke of the built runner.
`critical` tools run only in Firecracker microVMs on KVM: one fresh VM per execution from a digest-pinned,
reproducibly built guest, destroyed afterwards, with a host-checked attestation (distinct guest kernel boot,
pinned digests, VMM seccomp, cgroup limits). The CI job `vm isolation (KVM, Firecracker microVM)` proves this
on a real KVM host for every PR. No production KVM host is provisioned yet, so in a deployment without
`RUNNER_VM_URL` `critical` tools are still refused (`docs/INFRA_REQUIREMENTS.md` §4, ADR 0026). See `docs/TOOL_PLANE.md` §8 for the untested list.

## Core identity

Starting a run (`POST /v1/plans/:id/runs`) needs the caller's own Core session
in `x-wasla-core-session`, next to the plane's bearer token. `src/identity.ts`
verifies it against Core's existing `GET /v1/sessions/current` (core-v1
`AuthenticatedPrincipal`). It fails closed: a missing or refused session gets
401, and Core being unreachable, slow or off-contract gets 503. Nothing is
cached. The principal's ids (never the credential) and the request's
`x-correlation-id` are written to `RunRecord.initiator` / `correlationId` and
to every `execution` evidence record. The correlation id is also forwarded to
Core and to the runner.

The posture is explicit: set `WASLA_TOOLS_ENV=production` or
`WASLA_TOOLS_ENV=development` (`NODE_ENV=production` alone still means
production). The plane and the runners refuse to start when it is missing,
contradictory or unknown (`src/posture.ts`).

| Variable | Meaning |
| --- | --- |
| `CORE_URL` | Core origin. Mandatory with `NODE_ENV=production` (https), otherwise the plane refuses to start |
| `CORE_TIMEOUT_MS` | Verification timeout, 100–30000 (default 3000) |
| `TOOL_RUN_PERMISSION` | Additional Core session permission required to start a run (optional; the tool permission itself is decided below) |
| `TOOL_RUN_ROLES` | Comma-separated Core roles, at least one required |
| `TOOL_CORE_PERMISSIONS` | `0` turns off asking Core `POST /v1/tools/access/check` for `tools.execute` / `tools.approve` — refused in production |
| `TOOL_APPROVE_ROLES` | Additional Core roles an approver must hold (optional) |
| `TOOL_ORGANIZATION_ID` | Organization (uuid) the tool permissions are checked against (optional) |
| `TOOL_APPROVAL_TTL_MS` | Approval lifetime, 60000–86400000 (default 900000) |
| `STATE_DIR` | Durable state (audit log, ledger, kill switch, approvals). Mandatory with `NODE_ENV=production`: the plane refuses to start without it |
| `EVIDENCE_TOKEN`, `EVIDENCE_ISSUERS` | Ingestion pipeline credential (≥ 16 chars, not equal to `TOOL_PLANE_TOKEN` / `RUNNER_TOKEN`) and the comma-separated issuer names it may attest. Unset: machine evidence cannot be posted over HTTP. One without the other is refused. The control token can never post machine evidence |

In production the plane also asks the runner for its capabilities **before every dispatch** and does not send the tool unless the runner reports `production: true`, its own kill switch released, and the boundary the tier needs (`namespace-sandbox`/`vm`; `vm` for `critical`). Unreachable capabilities refuse the dispatch.

`schemas/PIN.json` records the `AuthenticatedPrincipal` shape at the pinned Core
commit, and `tests/contract-parity.test.ts` holds the validator to it.

## Supply chain

- Every action in `.github/workflows/ci.yml` is pinned to a full commit SHA with
  its tag as a comment: `actions/checkout` v7.0.1 (`3d3c42e5…`) and
  `actions/setup-node` v7.2.0 (`8fccf151…`), the same SHAs as the Wasla
  repositories (2026-12-10).
- `.github/dependabot.yml` opens weekly grouped minor/patch PRs for npm and
  GitHub Actions, majors one by one, and security updates in their own group.
  Nothing merges automatically; each PR is reviewed and verified by hand.
- Dependabot vulnerability alerts and automated security fixes are enabled on
  this repository (read back as `enabled: true` on 2026-12-10).
- CI gates the Tool Plane's own dependency tree on every PR (2026-12-11):
  `npm audit --audit-level=moderate`, `npm audit signatures` (registry
  signatures and provenance attestations), an OSV scan of `package-lock.json`
  with `osv-scanner` v2.7.1 pinned by sha256, a licence gate
  (`npm run check:licenses`, `scripts/check-licenses.mjs`) that fails on any
  locked package without a licence or outside the reviewed allow-list (SPDX
  `AND`/`OR`/`WITH` evaluated), and a CycloneDX SBOM that must be producible.
- Manifest fuzzing: `tests/fuzz-manifest.test.ts` is a seeded property fuzzer
  (no extra dependency) over manifest validation, risk/isolation policy, tier
  enforcement, the egress allowlist parser and the runner command table.
  `npm test` runs 400 cases per property; CI also runs `npm run test:fuzz`
  with 20000 cases on the fixed seed and 5000 on a per-run seed. Reproduce a
  failure with the printed `FUZZ_SEED` (and `FUZZ_RUNS`).

## Toolchain

- TypeScript 7 (`^7.0.2`). `tsconfig.build.json` sets `rootDir: "src"`
  explicitly, as TypeScript 7 requires (TS5011). The `dist/` layout is
  unchanged (36 files), and the emitted JavaScript is byte-identical to
  TypeScript 5.7.
- Node 26 is the CI and runtime target. Every CI job runs Node 26.15.0, the
  control-plane image ships Node 26, and `engines` is `>=26`: nothing older
  is tested. `scripts/check-dockerfile.mjs` refuses an image whose Node major
  differs from any `node-version` in `ci.yml`; the `container image` job
  checks the major of the Node the built image actually runs (2026-12-19).
- vitest 5 (`^5.1.2`) needs Node `^22.12 || ^24 || >=26` for development.
- `@types/node` is on the 26 line, the CI runtime. Dependabot ignores its
  majors until `node-version` in `ci.yml` moves.

## Container image

`Dockerfile` builds the **control plane** only. The build stage is `node:26.15.0-trixie-slim` and the runtime is
`gcr.io/distroless/nodejs26-debian13:nonroot`, both pinned by digest (Node 26, the CI major; distroless
publishes Node 26 only on Debian 13). The runtime has no shell and no
package manager, and runs as uid/gid 65532. It holds only `dist/` and `package.json` (there are no runtime
dependencies), owned by root so the process cannot change its own code. `NODE_ENV=production` is set, so the
image refuses to start without `TOOL_PLANE_TOKEN`, `CORE_URL` and the Core tool-permission check. Mount
`STATE_DIR` as a durable volume writable by 65532; `--read-only` works.

The runners are not containerised: they need host bubblewrap, a delegated cgroup v2 subtree and
`/dev/kvm`. `scripts/check-dockerfile.mjs` gates the definition in the required job
(`tests/check-dockerfile.test.ts`). The `container image (build and run, never pushed)` job builds and
runs it. Nothing is published or deployed from this repository.
