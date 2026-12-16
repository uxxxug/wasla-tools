# Tool plane execution log

Newest first. Every entry links the PR and the CI run it was verified by.
Earlier history (PR #1–#18) is in the git log; this log starts with the VM work.

## 2026-12-16 — Evidence store wired into the plane (directive §9.5)

- Change: `src/evidence-store/replicator.ts` and `server.ts` wiring: background
  replication of the evidence ledger and the audit chain, anchor check against the
  WORM copy, `GET /v1/evidence-store/health`, production requires the store unless
  `WASLA_EVIDENCE_STORE=off`. Store fixes: torn journal tail set aside, failed append
  rolled back, `audit()` survives a throwing read, single-flight `retryPending()`,
  unique spool temp names.
- Tests: `tests/evidence-replication.test.ts` (20) and one end-to-end test in
  `tests/evidence-store-s3.test.ts`, run locally against Versity Gateway v1.12.0
  (release binary, not the pinned image) — 14 passed. Production provider: Unverified.

## 2026-12-16 — Evidence storage to two independent destinations (directive §12)

- Change: new `src/evidence-store/` — one `EvidenceDestination` interface (no delete),
  a WASLA-host filesystem adapter, an S3 Object Lock (WORM) adapter written against
  the S3 API (SigV4, no SDK), and `DualEvidenceStore` that writes both in parallel and
  reports each destination separately (`complete` only when both acknowledged).
  Retention is configuration with no default (`EVIDENCE_STORAGE.md` §5).
- Tests: `tests/evidence-store.test.ts` (42, always run) and
  `tests/evidence-store-s3.test.ts` (13) against a real S3-compatible server with
  Object Lock (Versity Gateway v1.12.0, pinned by digest, loopback, random credentials),
  new CI job `evidence store (S3 Object Lock, local gateway)` with `WASLA_REQUIRE_S3=1`.
- Not done: wiring into `server.ts`; provider bucket, writer credential, host user and
  retention values are owner actions. MinIO was not obtainable here (Docker Hub and
  quay.io pulls refused, dl.min.io answers 410), so the real-server tests use Versity
  Gateway. New risks T-13, T-14.

## 2026-12-16 — CI runs on Merge Queue refs (`merge_group`)

- Change: `.github/workflows/ci.yml` gains `on: merge_group`. Nothing else changes: no job,
  step, pin or required-check name.
- Reason: handover §12 adds Merge Queue to all five repositories. A queued PR waits for
  the ruleset's three required checks (`typecheck, tests, doc gate`,
  `vm contract and refusal (no KVM host)`, `vm isolation (KVM, Firecracker microVM)`) on
  the queue's `gh-readonly-queue/main/*` ref. A workflow without `merge_group` never
  reports them there.
- Read before the change: no job has an `if:` and no step reads `github.event.*`,
  `github.head_ref` or `github.base_ref`. `concurrency` keys on `github.ref`, which is
  unique per queue entry. So every job behaves the same on a queue ref as on a PR.
- Not done here: enabling the queue is a ruleset change (a `merge_queue` rule on
  `Main protection (Tool Plane)`), and it follows only after this merges. Until then
  `merge_group` never fires and the PR path is unchanged.

## 2026-12-15 — Core pin d329b7d → ebfad78 (retires Core registry waiver)

- `schemas/PIN.json` `commit` moved from `d329b7d7` to Core main `ebfad787`, and
  `source`/`introducedBy` now name `waslah-app/core` (the old `uxxxug/wasla-core` name
  only redirects). Historic run links below are left as recorded.
- Reason: Core's cross-repository registry check reported this pin behind
  `POST /v1/tools/access/check`, carried by a pin waiver in `contracts/registry.json`
  that expires 2026-12-27.
- Re-reviewed on `ebfad787` (YAML parse of `contracts/openapi/core-v1.yaml`, not grep):
  `AuthenticatedPrincipal`, `Role`, `Permission` and `GET /v1/sessions/current` are
  identical to `d329b7d`; `POST /v1/tools/access/check` request (`permission` required,
  `organization_id`), response (`allowed`, `principal_id`, `permission` required) and
  `ToolPermission` (`tools.execute`, `tools.approve`) match `consumesToolAccess`.
  Vendored `contracts/tools/*.schema.json` are byte-identical (sha256 unchanged).
- Local: Node 26.15.0, `tsc --noEmit` clean, `vitest run` 322 passed / 0 failed /
  73 skipped (namespace, cgroup and KVM suites; no `/dev/kvm` in the audit sandbox),
  `check:docs` passed. CI verdict on this PR.
- Follow-up in Core: remove the `wasla-tools` pin waiver once this merges.

## 2026-12-15 — Review governance: `@xuuux-voox` is the sole code owner

- Fact: `main` had no `CODEOWNERS` in `/`, `.github/` or `docs/`, so the ruleset's
  `require_code_owner_review` had nothing to enforce and any collaborator's approval counted.
- Change: `.github/CODEOWNERS` with the single rule `* @xuuux-voox` (owner directive
  2026-12-15 §3/§11). No ruleset change. Limit: admin collaborators can still edit rulesets;
  reducing permissions is an owner decision.
- Verify after merge: `GET /repos/waslah-app/tools/codeowners/errors` is empty.

## 2026-12-13 — Approval ⇄ inputs binding and write-ahead audit (on PR #22)

- Review of PR #22 head 53132d4: `ApprovalRecord.inputsDigest` was stored but never
  compared (`ApprovalCheck` had no digest); the orchestrator kept the caller's input
  references; consumption mutated the approval before its audit entry; approve/deny,
  kill-switch release, tool register/transition and evidence posts changed state before
  the audit append; `finishAudit` failures went to stderr only.
- Fix: frozen JSON deep copy of plan + inputs, digest recomputed before every gated
  attempt and compared in `ApprovalStore.evaluate()`; approvals do not cover runs that
  started before the decision; look-alike plans refused. Write-ahead commit for every
  durable change, rollback of failed appends, torn-tail recovery, `audit.seq` in
  `state.json` reconciled on start, audit outbox, degraded mode.
- Tests: `tests/approval-binding.test.ts` (16), `tests/audit-durability.test.ts` (16,
  fault injection at the audit fs boundary and the snapshot write). Local: 356 passed,
  38 skipped (KVM / cgroup delegation), 1 host-specific failure that also fails on
  `main` (seccomp clone3 test, gVisor-like sandbox kernel). CI: see the PR.

## 2026-12-13 — Control plane around isolated execution (control-plane PR)

- Audit of `main` b5e5944: approvals were never wired (`server.ts` passed no
  `approvals`, so every `high`/`critical` tool was refused); the orchestrator asked
  for approval only for the primary tool, so a fallback that needed approval would
  have run on the primary's (latent — unreachable while nothing was approved);
  no kill switch, cancel or capability endpoints; registry and run decisions were
  recorded only as evidence, not in an append-only control audit.
- Added: hash-chained audit log (`src/audit.ts`), kill switch and approval store
  (`src/control.ts`), `tools.execute`/`tools.approve` decided by Core
  (`POST /v1/tools/access/check`, wasla-core PR #130, ADR 0033), runner
  `/v1/runs/:id/cancel`, `/v1/kill-switch` (latch, 423, VM `killAll`) and
  `/v1/capabilities`, per-candidate approval in the orchestrator.
- Falsification: disabling self-approval refusal, the audit `prevHash` check, the
  runner 423 latch, the "no approval mechanism ⇒ refuse" default, per-candidate
  approval and the production requirement for Core tool permissions each fails
  at least one test.
- Not done here: Core ingestion of audit entries (no Core endpoint — BLOCKED),
  jailer (next PR, KVM-gated), quorum approvals (owner decision).

## 2026-12-13 — Guest pids.max proven, teardown failure proven (PR #21)

- Re-audit of `main` c9050226 / [run 49042154534](https://github.com/uxxxug/wasla-tools/actions/runs/49042154534):
  the memory test passes legitimately: the guest memcg `memory.events` `oom_kill`
  stops a 400 MiB tool in a 256 MiB guest in ~3 s, well before either deadline;
  no skip or weakened assertion.
- Finding (real KVM, [run 49050207903](https://github.com/uxxxug/wasla-tools/actions/runs/49050207903)):
  the fork bomb reported guest `pids.events` `max` = 0. The agent set `RLIMIT_NPROC`
  equal to `pids.max`; the kernel checks the rlimit first, so the bomb was held by the
  rlimit and the cgroup limit was never exercised. Fix: `RLIMIT_NPROC` = `pids.max` + 8
  (per-uid backstop), so `pids.max` is the limit; the fork-bomb and process-cap KVM
  tests now require guest-counted `pids.max` refusals. Guest agent and rootfs re-pinned
  (rootfs `sha256:89cb3e7f…`, rebuilt reproducibly in CI).
- New stand-in-VMM tests with a real run cgroup (own subtree; required under
  `WASLA_REQUIRE_KVM=1`): a process left behind in its own session is killed with the
  run cgroup; a run cgroup the host cannot remove (EBUSY) fails the run with no result
  and no attestation. The VMM-crash stand-in test gets a 20 s harness budget (2–5 s on
  node 26, over vitest's 5 s default; it asserts nothing about time).
- Green: [run 49050666249](https://github.com/uxxxug/wasla-tools/actions/runs/49050666249)
  (KVM job 73/73, none skipped; probe VERIFIED on the new image).
- Known limit: without a cgroup delegation (non-production only; production refuses
  it) a process that escapes the VMM's process group is not tracked.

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
