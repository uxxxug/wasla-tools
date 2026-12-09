# ADR 0025 — Place the tool plane outside Core, as a control plane plus isolated runners

**Status:** proposed (implementation exists as `@wasla/tool-plane`; not deployed; the owner decision this ADR asks for — hosting and approval policy — is still open)
**Date:** 2026-12-09
**Deciders:** owner (not yet asked), architecture
**Related:** O-8 vision, ADR 0003 (identity ownership), ADR 0022 (integration through Core), mandate §5–§9

## Context

The mandate asks for a general capability to ingest, verify, run, update and retire
open-source tools and projects. Nothing of the kind exists in the six repositories: a
repository-wide search for a tool registry, an ingestion adapter or an isolation policy
returns nothing.

Two failure modes are worse than the gap itself:

1. **Import mistaken for integration.** Copying a project's files into a repository, or a
   green CI run, is treated as proof that the tool works.
2. **Unbounded privilege.** An accepted tool is granted host access because "it needs it".

## Decision

1. **Core does not host the tool plane.** Core gains a *contract* for the tool registry
   (shape of a record, lifecycle states, evidence requirements) and nothing executable.
   Core remains the owner of identity, permissions, audit and events; the tool plane
   consumes those contracts and never duplicates them.
2. **The control plane is its own service** (`wasla-tools`), owning the live registry,
   the ingestion adapters, the isolation policy, the planner and the evidence ledger.
3. **Execution happens in isolated runners**, one tool invocation per request, returning
   raw output plus a measured artifact digest. A runner never writes registry state and
   never announces success.
4. **Success is a type that carries evidence.** There is no boolean "ok" for a tool
   outcome: the only way to assert a verified result is to present an evidence record
   whose subject, artifact digest and `verified` phase match the run.
5. **Isolation is derived, not requested.** The tool's declared needs are inputs to a
   policy that clamps them; a request above the ceiling is reduced and the reduction is
   recorded as a reason.

## Consequences

- Products reach tools by capability contract, never by name, so replacing an implementation
  is a registry change, not a product change.
- A tool cannot become `available` without a health check evidenced against the reviewed
  digest, which makes the "in the repo but not usable" distinction enforceable rather than
  documentary.
- The control plane adds a service to operate (own database, own backups, own monitoring).
  It is not free, and it should not be stood up before the owner decides the hosting
  question (D-7 in the open work register).
- Runners are a new attack surface; the local runner proves the execution protocol
  (deadline, digest, output contract) against a real process, not a sandbox.

## Alternatives rejected

- **A Core module.** Would make Core a repository of every tool and project, which §9 of the
  mandate forbids, and would put an execution path inside the shared layer whose blast
  radius is every product.
- **A registry without evidence states.** Collapses `accepted` into `available`, which is
  exactly the "imported means integrated" failure the mandate calls out.
- **Per-product tool registries.** Duplicates truth across Move, Market and Trust, against
  principle 4 of the ownership reference.

## Not decided here

- Where the control plane is hosted (owner decision D-7).
- Who approves high-risk tools, and on what cadence.
- The update/rollback policy per tool kind.
