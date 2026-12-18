# Evidence storage: two independent destinations

Owner directive §12: the evidence and audit system stores to two destinations
in parallel — (1) WASLA-owned infrastructure and (2) an external store with
WORM / Object Lock semantics. This document describes the code in
`src/evidence-store/`, how each destination is secured, how health is
reported, and how retention is configured. It sets **no** retention period:
that is an owner decision (§5).

Status: implemented, tested, and wired into the plane: `src/server.ts` builds
an `EvidenceReplicator` (`src/evidence-store/replicator.ts`) that replicates
the evidence ledger and the audit chain in the background, serves
`GET /v1/evidence-store/health`, and refuses a production start without a
store (§7). Not deployed; no bucket, credential or retention value is
provisioned or set by this repository (§8, owner decisions in §5).

## 1. Model

Everything stored is an immutable, content-addressed object: the key is the
sha256 of the bytes (`evidence-record`, `audit-segment` or `artifact`). Two
builders exist in `src/evidence-store/index.ts`:

- `evidenceRecordObject(record)` — one `EvidenceRecord`, canonical JSON.
- `auditSegmentObject(entries)` — a contiguous run of audit entries as JSONL;
  refused if not contiguous. Storing a segment on the WORM destination
  anchors the audit head outside this host (risk T-8).

One interface (`EvidenceDestination` in `src/evidence-store/contracts.ts`):
`put`, `read`, `health`, `credentialScope`. **There is no delete.**

| Destination | Module | Kind |
| --- | --- | --- |
| WASLA host directory | `src/evidence-store/fs-destination.ts` | `wasla-host` |
| S3-compatible bucket with Object Lock | `src/evidence-store/s3-destination.ts` (SigV4 in `src/evidence-store/sigv4.ts`) | `s3-object-lock` |

`DualEvidenceStore` (`src/evidence-store/dual-store.ts`) writes to both.

## 2. Per-destination results, never one verdict

`put()` returns one receipt per destination, each with its own status:

| Status | Meaning | Retried? |
| --- | --- | --- |
| `stored` | written by this call and confirmed (read-back hash; on S3 also version id and retention read back) | — |
| `already-present` | identical bytes already there (idempotent retry) | — |
| `failed` | not confirmed (down, timeout, HTTP error, no retention read back) | yes |
| `conflict` | different bytes under this digest, or an S3 object with the right bytes but no retention, or a receipt for another digest | **no**; operator action |

The outcome `state` is `complete` only when **every** destination
acknowledged; `partial` when at least one did and one did not; `failed` when
none did; `conflict` when any destination reported a conflict. `complete` is
the only field a caller may read as "stored". `health()` returns a list, one
entry per destination, each with its own `status`, checks, `pending` backlog
and `conflicts` count — there is deliberately no combined `ok`.

Safe retries: each destination is retried inside one call with bounded
exponential backoff (`retry.attempts`, `baseDelayMs`, `maxDelayMs`). Because
the key is the digest and neither adapter overwrites, a retry is either the
same object (`already-present`) or a visible `conflict`. Bytes are spooled on
the WASLA host before any destination is called, and a hash-chained,
fsynced journal (`<stateDir>/journal.jsonl`) records each receipt, so a
destination that was down is caught up by `retryPending()` — even after a
restart — and only that destination is written again. A journal write that
fails throws: the caller must not proceed as if evidence were stored. A
tampered journal refuses to load (`JOURNAL_BROKEN`).

`verify(digest)` reads from every destination (S3 pinned to the
acknowledged version) and reports `agree`, `disagree` or `unreadable`.
`audit()` re-reads everything every destination acknowledged and lists what
is no longer intact: `missing` (deleted), `tampered`, `hidden` (S3 delete
marker over the locked version).

## 3. Health checks

| Destination | `healthy` requires |
| --- | --- |
| WASLA host | root is a real directory (not a symlink), not group/other-writable, owned by the writer uid, a write probe (fsync + read-back) passes, free space ≥ `minFreeBytes` |
| S3 Object Lock | `GetObjectLockConfiguration` says `Enabled`; versioning `Enabled`; with `bucket-default` retention, a default retention rule exists |

A bucket without Object Lock is reported `down`: it is not this destination.

## 4. Separate keys and permissions

The store refuses two destinations with the same `credentialScope()` (same
uid + root, or same endpoint + bucket + access key id), and each destination
reads only its own variables (§6). The S3 secret never appears in a receipt,
error, health check or log; `credentialScope()` contains a sha256 prefix of
the access key id, not the key.

WASLA host (owner action to provision):

- a dedicated system user owns `WASLA_EVIDENCE_HOST_ROOT` (0700); the plane's
  other processes and the runners do not run as it;
- files are written 0400 and placed with `link()`, which never replaces an
  existing file. A POSIX directory cannot refuse its own owner, so deletion
  and editing on this destination are **detected** (`audit()`, `verify()`),
  not prevented. Prevention is the WORM destination's job.

S3 writer credential — least privilege. With `bucket-default` retention:

```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Action": ["s3:PutObject", "s3:GetObject", "s3:GetObjectVersion", "s3:GetObjectRetention",
               "s3:GetBucketObjectLockConfiguration", "s3:GetBucketVersioning"],
    "Resource": ["arn:aws:s3:::<bucket>", "arn:aws:s3:::<bucket>/<prefix>*"]
  }]
}
```

With `per-object` retention add `s3:PutObjectRetention` (S3 requires it for
the `x-amz-object-lock-*` headers on PutObject). Never grant
`s3:DeleteObject`, `s3:DeleteObjectVersion`, `s3:BypassGovernanceRetention`,
`s3:PutBucketObjectLockConfiguration`, `s3:PutBucketPolicy` or
`s3:PutObjectLegalHold` to this credential. In `COMPLIANCE` mode no
principal, including the bucket owner, can shorten or remove retention; in
`GOVERNANCE` mode a principal with `s3:BypassGovernanceRetention` can — the
mode is part of the owner decision in §5.

## 5. Retention configuration (owner decision — no default)

The code contains no retention period. `src/evidence-store/retention.ts`
refuses to build the S3 destination unless retention is configured
explicitly; an absent or malformed value is a start-up error
(`RETENTION_NOT_CONFIGURED`), never a fallback. Two shapes:

| `WASLA_EVIDENCE_S3_RETENTION_SOURCE` | Other variables | Behaviour |
| --- | --- | --- |
| `bucket-default` | none | the bucket's own default retention rule applies; health is `down` without one; every write must read back a retention or it is not `stored` |
| `per-object` | `WASLA_EVIDENCE_S3_RETENTION_MODE` = `GOVERNANCE` or `COMPLIANCE`; `WASLA_EVIDENCE_S3_RETENTION_DAYS` = integer ≥ 1 | each write requests `retainUntil = now + days`; a shorter or different-mode retention read back is `failed` |

`RETENTION_DAYS` accepts 1..36500 only to reject typos; that range is not a
policy. The values in the tests (1 day) are test values on a throw-away
server. Choosing the source, the mode and the period — and whether it
differs per object class — is recorded as an Owner action (§7). Note for
that decision: once a `COMPLIANCE` retention is applied it cannot be
shortened by anyone until it expires.

## 6. Configuration

`evidenceStoreFromEnv()` requires every variable below (except the optional
ids and prefix); nothing is defaulted except the destination ids.

| Variable | Destination |
| --- | --- |
| `WASLA_EVIDENCE_STATE_DIR` | journal + spool (WASLA host; must not overlap the host root) |
| `WASLA_EVIDENCE_HOST_ROOT`, `WASLA_EVIDENCE_HOST_ID` | WASLA host |
| `WASLA_EVIDENCE_S3_ENDPOINT`, `_REGION`, `_BUCKET`, `_PREFIX`, `_ID` | WORM |
| `WASLA_EVIDENCE_S3_ACCESS_KEY_ID`, `WASLA_EVIDENCE_S3_SECRET_ACCESS_KEY` | WORM only |
| `WASLA_EVIDENCE_S3_RETENTION_SOURCE`, `_MODE`, `_DAYS` | WORM (§5) |

## 7. Wiring into the plane (`replicator.ts`)

- `createToolPlane({ evidenceStore })` builds an `EvidenceReplicator`. The
  main block builds the store with `evidenceStoreFromEnv()` whenever a
  `WASLA_EVIDENCE_*` variable is set, and always in production. Production
  refuses to start without it unless `WASLA_EVIDENCE_STORE=off` is set
  explicitly (an owner decision; reported as `evidenceStore.optedOut` in
  `/v1/capabilities`). `off` together with `WASLA_EVIDENCE_*` is refused.
  The WORM secret must differ from `TOOL_PLANE_TOKEN` and `RUNNER_TOKEN`.
- Write path: the local state (`state.json`, `audit.log`) stays the
  write-ahead source of truth; requests never wait on a remote destination.
  The replicator catches up in the background, so a crash between a local
  commit and replication loses nothing: on start it reconciles the whole
  ledger by digest, and the audit anchor cursor is the highest `to` of the
  `audit-segment` labels in the journal.
- One tick (single-flight, interval default 30 s, `unref`): reconcile the
  ledger → anchor the audit tail as one contiguous segment (≤ 1000 entries,
  label `{from, to, head}`) → `retryPending()` (itself single-flight) →
  every `auditEvery` ticks (default 10, and the first) `audit()` and
  `verifyAuditAnchors()`. New missing / tampered / hidden copies, conflicts
  and anchor mismatches are written once each to the audit log as
  `evidence-store.finding` and to stderr. A destination that cannot be read
  right now is a health matter, not a finding.
- `GET /v1/evidence-store/health` (admin credential): one entry per
  destination with its own status, checks, backlog and conflicts, plus the
  last tick and `anchoredTo`. There is no combined verdict.
- Restore: `ledgerRecordsFromObjects()` orders records read back from a
  destination by their `prevHash` chain and refuses a gap, a fork or a
  duplicate; `EvidenceLedger` then recomputes every hash on load.
  `readIntact()` prefers the WORM copy and re-hashes it.

### Limits of local protection (Fact)

- The WASLA-host copy, the journal and the spool are owned by the plane's
  uid: that uid can delete or rewrite them. On that destination the store
  only detects (`audit()` against the digest key, and against the WORM
  copy); it cannot prevent.
- `verifyAuditAnchors()` detects a local audit log that was edited, cut or
  fully rewritten with a recomputed chain, but only for entries already
  anchored, and only while the journal that lists the anchors is intact.
  An attacker with the host can delete the journal and the log together;
  the locked segments then still exist on the WORM bucket, but finding them
  needs `s3:ListBucket`, which the writer deliberately lacks. A separate
  read-only auditor credential with ListBucket is an owner decision.
- Entries written after the last tick (≤ one interval) are not yet anchored.

## 8. Not done here (Fact / Owner action)

- Owner action: provision the WORM bucket (provider, region, Object Lock at
  creation, versioning), the writer credential with the policy in §4, the
  host user and directory, and decide retention (§5). No external service
  is enabled or purchased by this repository.
- The real-server tests run against Versity Gateway (posix backend), not AWS
  S3 or MinIO (MinIO binaries and images were not obtainable from this
  environment). Behaviour on a specific provider is Unverified until tested
  there.

## 9. Tests

- `tests/evidence-store.test.ts` (always runs): host destination, retention
  without default, configuration refusals, and the two-destination store
  with a controllable in-memory stand-in for the WORM side (partial failure
  both ways, both down, down then recovered, restart, backoff, conflict,
  lying receipt, tampered and deleted host copy, lost spool, tampered
  journal).
- `tests/evidence-store-s3.test.ts`: against a real S3-compatible server
  with Object Lock (`scripts/s3-objectlock-local.sh`; CI job
  `evidence store (S3 Object Lock, local gateway)` with
  `WASLA_REQUIRE_S3=1`): health, COMPLIANCE/GOVERNANCE retention read back,
  single version on retry, refusal on a bucket without Object Lock, a write
  accepted but not locked is not `stored`, locked
  version not deletable or shortenable even by the owner, writer key cannot
  delete or reconfigure, delete marker detected as `hidden`, conflict not
  overwritten, payload hash enforced by the server, real outage (server
  stopped) then recovery, and an end-to-end run: the plane replicates its
  ledger and audit chain to the locked bucket, the writer cannot delete
  what it wrote, anchors verify, and the ledger restores from the WORM copies
  alone.
- `tests/evidence-replication.test.ts` (always runs, WORM stand-in): wiring,
  per-destination health route, idempotency, single-flight ticks, partial
  failure and recovery, restart (unreplicated records and backlog, anchor
  cursor), hash mismatch audited once, a throwing destination read, a local
  audit log rewritten with a valid chain or shortened, the scheduler,
  restore drill and refusals (gap, forged record, fork), production
  posture, torn journal tail, single-flight `retryPending()`, spool names.

```bash
npx vitest run tests/evidence-store.test.ts
eval "$(scripts/s3-objectlock-local.sh start)"
WASLA_REQUIRE_S3=1 npx vitest run tests/evidence-store-s3.test.ts
scripts/s3-objectlock-local.sh stop
```
