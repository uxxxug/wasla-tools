/**
 * Evidence storage entry point: object builders for the two things the plane
 * must keep (evidence records and audit segments) and the environment
 * loader, plus the restore helpers. `server.ts` wires the store through
 * `replicator.ts`; see `docs/EVIDENCE_STORAGE.md` §7.
 */

import { relative, isAbsolute } from 'node:path';
import { canonical, type AuditEntry } from '../audit.js';
import type { EvidenceRecord } from '../evidence.js';
import { EvidenceStoreError, evidenceObject, type EvidenceObject } from './contracts.js';
import { DualEvidenceStore, type RetryPolicy } from './dual-store.js';
import { FsEvidenceDestination } from './fs-destination.js';
import { retentionFromEnv } from './retention.js';
import { S3ObjectLockDestination } from './s3-destination.js';

export * from './contracts.js';
export { DualEvidenceStore } from './dual-store.js';
export type { DestinationStatus, StoreOutcome, VerifyOutcome, RetryPolicy, OutcomeState, ObjectLabel } from './dual-store.js';
export { EvidenceReplicator } from './replicator.js';
export type { ReplicatorOptions, ReplicatorFinding, TickReport, AnchorCheck } from './replicator.js';
export { FsEvidenceDestination } from './fs-destination.js';
export { S3ObjectLockDestination } from './s3-destination.js';
export { retentionFromEnv, validateRetention } from './retention.js';
export type { RetentionConfig, LockMode } from './retention.js';

/** One evidence record as a canonical JSON object (same canonical encoding as the audit chain). */
export function evidenceRecordObject(record: EvidenceRecord): EvidenceObject {
  return evidenceObject(Buffer.from(canonical(record), 'utf8'), 'evidence-record', 'application/json');
}

/**
 * A contiguous run of audit entries as JSONL. Storing segments on the WORM
 * destination anchors the audit head outside this host: whoever rewrites the
 * local log cannot rewrite the locked segment that already contains `head`.
 */
export function auditSegmentObject(entries: readonly AuditEntry[]): EvidenceObject {
  if (entries.length === 0) throw new EvidenceStoreError('an audit segment needs at least one entry', 'INVALID_OBJECT');
  for (let i = 1; i < entries.length; i += 1) {
    if (entries[i]!.seq !== entries[i - 1]!.seq + 1 || entries[i]!.prevHash !== entries[i - 1]!.hash) {
      throw new EvidenceStoreError(`audit segment is not contiguous at seq ${entries[i]!.seq}`, 'INVALID_OBJECT');
    }
  }
  const body = entries.map((e) => canonical(e)).join('\n') + '\n';
  return evidenceObject(Buffer.from(body, 'utf8'), 'audit-segment', 'application/x-ndjson');
}

/** Parses an audit segment object back into entries; throws when it is not a contiguous chain. */
export function auditEntriesFromSegment(bytes: Uint8Array): AuditEntry[] {
  const lines = Buffer.from(bytes).toString('utf8').split('\n').filter((line) => line.length > 0);
  const entries = lines.map((line, index) => {
    try {
      return JSON.parse(line) as AuditEntry;
    } catch {
      throw new EvidenceStoreError(`audit segment line ${index + 1} is not JSON`, 'INVALID_OBJECT');
    }
  });
  auditSegmentObject(entries); // contiguity check
  return entries;
}

/**
 * Restore: orders evidence records read back from a destination into one
 * chain (genesis first, each `prevHash` the previous `hash`). Refuses a
 * fork (two records after one), a gap (a record whose predecessor is not
 * there) and duplicates, so a partial or altered set cannot be restored as
 * if it were whole. The caller then hands the result to `EvidenceLedger`,
 * which recomputes every hash.
 */
export function ledgerRecordsFromObjects(objects: readonly Uint8Array[]): EvidenceRecord[] {
  const byPrev = new Map<string, EvidenceRecord>();
  const ids = new Set<string>();
  for (const bytes of objects) {
    const record = JSON.parse(Buffer.from(bytes).toString('utf8')) as EvidenceRecord;
    if (ids.has(record.id)) throw new EvidenceStoreError(`duplicate evidence record ${record.id}`, 'INVALID_OBJECT');
    ids.add(record.id);
    const key = record.prevHash ?? '';
    if (byPrev.has(key)) throw new EvidenceStoreError(`evidence chain forks after ${key || 'genesis'}`, 'INVALID_OBJECT');
    byPrev.set(key, record);
  }
  const out: EvidenceRecord[] = [];
  let cursor = '';
  while (byPrev.has(cursor)) {
    const record = byPrev.get(cursor)!;
    out.push(record);
    cursor = record.hash;
  }
  if (out.length !== objects.length) {
    throw new EvidenceStoreError(`evidence chain has a gap: ${objects.length - out.length} record(s) do not link to the genesis chain`, 'INVALID_OBJECT');
  }
  return out;
}

function required(env: Record<string, string | undefined>, name: string): string {
  const value = env[name]?.trim();
  if (!value) throw new EvidenceStoreError(`${name} is not set`, 'INVALID_CONFIG');
  return value;
}

function inside(parent: string, child: string): boolean {
  const rel = relative(parent, child);
  return rel === '' || (!rel.startsWith('..') && !isAbsolute(rel));
}

/**
 * Builds the two-destination store from the environment. Every value is
 * required; each destination reads its own variables (the S3 credential is
 * only ever read from `WASLA_EVIDENCE_S3_*`). Retention has no default.
 */
export function evidenceStoreFromEnv(env: Record<string, string | undefined> = process.env, retry?: RetryPolicy): DualEvidenceStore {
  const stateDir = required(env, 'WASLA_EVIDENCE_STATE_DIR');
  const hostRoot = required(env, 'WASLA_EVIDENCE_HOST_ROOT');
  if (inside(hostRoot, stateDir) || inside(stateDir, hostRoot)) {
    throw new EvidenceStoreError('WASLA_EVIDENCE_STATE_DIR and WASLA_EVIDENCE_HOST_ROOT must not contain each other', 'INVALID_CONFIG');
  }
  const host = new FsEvidenceDestination({ id: env.WASLA_EVIDENCE_HOST_ID?.trim() || 'wasla-host', root: hostRoot });
  const worm = new S3ObjectLockDestination({
    id: env.WASLA_EVIDENCE_S3_ID?.trim() || 'worm',
    endpoint: required(env, 'WASLA_EVIDENCE_S3_ENDPOINT'),
    region: required(env, 'WASLA_EVIDENCE_S3_REGION'),
    bucket: required(env, 'WASLA_EVIDENCE_S3_BUCKET'),
    ...(env.WASLA_EVIDENCE_S3_PREFIX?.trim() ? { prefix: env.WASLA_EVIDENCE_S3_PREFIX.trim() } : {}),
    credentials: {
      accessKeyId: required(env, 'WASLA_EVIDENCE_S3_ACCESS_KEY_ID'),
      secretAccessKey: required(env, 'WASLA_EVIDENCE_S3_SECRET_ACCESS_KEY'),
    },
    retention: retentionFromEnv(env),
  });
  return new DualEvidenceStore({ destinations: [host, worm], stateDir, ...(retry ? { retry } : {}) });
}
