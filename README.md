# @wasla/tool-plane

Control plane for ingesting and operating externally sourced tools, built to
`WASLA_ENGINEERING_MANDATE` §5–§9. It owns the registry, the ingestion adapters,
the isolation policy, the planner and the evidence ledger. It does **not**
execute tools and does not announce success without evidence.

```bash
npm ci
npm run typecheck
npm test          # 48 tests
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
src/server.ts           HTTP surface; execution refused without a runner
scripts/check-docs.mjs  doc gate: every module documented, every doc linked
schemas/                tool-manifest v1 JSON Schema
```

## Where this lives

This repository is the control plane. The contract it publishes for other
services to read — the manifest and the record — is proposed to CORE in
`uxxxug/wasla-core` (ADR 0025, pull request #92). CORE owns the contract; this
repository owns the machinery. Nothing here is deployed, and no runner exists
yet, so no isolation claim in these documents rests on a live sandbox.

## Status

Prototype, tested locally (48 tests, typecheck clean). Not merged, not deployed,
no runner implemented, no real scan performed. See `docs/TOOL_PLANE.md` §8 for
the untested list.
