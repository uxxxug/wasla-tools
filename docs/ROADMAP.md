# Tool plane roadmap

Owner: Tools track. Labels: VERIFIED (evidence linked), PARTIALLY VERIFIED,
NOT VERIFIED, BLOCKED (external need), FAILED. Updated with every merged batch;
see [`EXECUTION_LOG.md`](EXECUTION_LOG.md) for dates, PRs and CI runs.

## Done

| Item | Evidence | Label |
| --- | --- | --- |
| Registry, lifecycle, evidence ledger, 8 ingestion adapters, manifest gate | PR #1–#2, `tests/registry.test.ts`, `tests/evidence.test.ts`, `tests/validate.test.ts` | VERIFIED (tests) |
| Namespace sandbox runner (bubblewrap), custom seccomp, cgroup v2 limits, egress allowlist proxy, tier requirements | PR #13, #14, `tests/runner-sandbox.test.ts`, `tests/runner-hardening.test.ts` | VERIFIED (CI on ubuntu-24.04) |
| SCA, licence gate, SBOM, seeded manifest fuzzing | PR #15 | VERIFIED (CI) |
| Runs bound to a Core principal and correlation id | PR #16, `tests/identity.test.ts` | VERIFIED (contract tests); live Core NOT VERIFIED |
| `io.max`, measured `RLIMIT_DATA`, Node 26.15.0 job | PR #18 | VERIFIED (CI) |
| VM contract, lifecycle, attestation gate | PR #19, `tests/runner-vm.test.ts` | VERIFIED (tests) |
| Real Firecracker microVM backend on KVM, pinned reproducible guest, VM runner process, KVM CI job | PR #20, `tests/runner-firecracker.kvm.test.ts`, ADR 0026 | VERIFIED in CI on a GitHub-hosted KVM runner |
| Control plane around isolated execution: approvals end to end, central kill switch (both runners, VM `killAll`), `GET /v1/capabilities`, `POST /v1/runs/:id/cancel`, `tools.execute`/`tools.approve` decided by Core, hash-chained append-only audit log | control-plane PR (2026-12-13), wasla-core PR #130, `tests/control-plane.test.ts`, `tests/control.test.ts`, `tests/audit.test.ts`, `tests/runner-control.test.ts`, `tests/tool-access.test.ts` | VERIFIED (tests, CI); live Core NOT VERIFIED |
| Evidence storage to two independent destinations: WASLA host directory + S3 Object Lock (WORM); per-destination receipts and health; idempotent digest-keyed retries; spool + journal; tamper/delete detection; retention configuration without a default | evidence-store PR, `tests/evidence-store.test.ts`, `tests/evidence-store-s3.test.ts` (real S3-compatible Object Lock server), [`EVIDENCE_STORAGE.md`](EVIDENCE_STORAGE.md) | VERIFIED (tests, local gateway); wired into `server.ts` via `replicator.ts` (`tests/evidence-replication.test.ts`); no provider bucket |

## Next

| Item | Notes | Label |
| --- | --- | --- |
| Per-consumer scoped client credentials, OpenAPI for control plane and runners, consumer contract for Core/products | consumers call the control plane only, never a runner | NOT VERIFIED |
| Production KVM host for the VM runner; Firecracker jailer | external infrastructure, owner decision (`INFRA_REQUIREMENTS.md` §4) | BLOCKED (resource) |
| Core audit ingestion of tool-plane audit entries (anchor the chain head outside this host) | no Core endpoint exists | BLOCKED (cross-repo) |
| WORM bucket on the production provider, writer credential, retention values; a read-only auditor credential with ListBucket | owner actions (`EVIDENCE_STORAGE.md` §5, §7, §8); wiring is done and tested against a local gateway only | BLOCKED (owner) |
| Multi-party approvals (quorum), approval UI | owner decision on policy | NOT VERIFIED |
