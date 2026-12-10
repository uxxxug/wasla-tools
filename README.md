# @wasla/tool-plane

Control plane for ingesting and operating externally sourced tools, built to
`WASLA_ENGINEERING_MANDATE` §5–§9. It owns the registry, the ingestion adapters,
the isolation policy, the planner and the evidence ledger. It does **not**
execute tools and does not announce success without evidence.

```bash
npm ci
npm run typecheck
npm test          # 102 tests
npm run check:docs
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

## Layout

```
src/contracts.ts        types: manifests, capability contracts, plans, runs
src/evidence.ts         append-only hash-chained ledger; no boolean success
src/policy.ts           risk classification and least-privilege isolation
src/registry.ts         lifecycle state machine and discrepancy reporting
src/adapters/index.ts   8 adapters: OCI, WASM, CLI, npm, PyPI, MCP, OpenAPI, connector
src/orchestrator.ts     plan by capability contract, validate, run, record
src/server.ts           authenticated HTTP surface; execution refused without a runner
src/validate.ts         manifest gate (contract + cross-field rules)
src/store.ts            atomic state snapshot; verified restore
src/runner/local.ts     real local executor: hard timeout, scrubbed env, output cap
src/runner/http.ts      authenticated runner endpoint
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

Prototype, tested locally (102 tests, typecheck + build clean). Not deployed, no
real scan performed, no container/VM runner. The HTTP surface is authenticated
and state survives a restart. See `docs/TOOL_PLANE.md` §8 for the untested list.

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
