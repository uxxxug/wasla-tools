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

## Next

| Item | Notes | Label |
| --- | --- | --- |
| Control-plane kill switch (engage by operator, release by owner) wired to both runners | runner-side `killAll` exists in the Firecracker backend | NOT VERIFIED |
| Approvals API for `high`/`critical` (bound to tool id + digest + risk, expiry, approver ≠ initiator) | the orchestrator's `approvals` dependency is not wired in `server.ts`, so high/critical are always refused today | NOT VERIFIED |
| Per-consumer scoped client credentials, OpenAPI for control plane and runners, consumer contract for Core/products | consumers call the control plane only, never a runner | NOT VERIFIED |
| Runner `GET /v1/capabilities`, `POST /v1/runs/:id/cancel` | | NOT VERIFIED |
| Production KVM host for the VM runner; Firecracker jailer | external infrastructure, owner decision (`INFRA_REQUIREMENTS.md` §4) | BLOCKED (resource) |
| Core: `tools.execute` permission, audit ingestion of tool runs | needs wasla-core change | BLOCKED (cross-repo) |
