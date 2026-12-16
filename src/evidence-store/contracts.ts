/**
 * Evidence storage: one abstraction, independent destinations (owner directive §12).
 *
 * Evidence records and audit segments are stored as immutable,
 * content-addressed objects: the key IS the sha256 of the bytes, so a write
 * is idempotent (writing the same bytes twice is the same object) and a
 * destination that returns different bytes under that key is either tampered
 * with or wrong — never "a newer version".
 *
 * Every destination answers for itself. There is deliberately no boolean
 * "stored" for the whole set: a caller gets one receipt per destination, and
 * `complete` is true only when every configured destination acknowledged the
 * same digest (`dual-store.ts`).
 *
 * There is no delete operation anywhere in this interface. Removing evidence
 * is not a capability the plane has; on the WORM destination it is refused by
 * the storage itself, on the WASLA host it is detected (`DualEvidenceStore.audit`).
 */

import { createHash } from 'node:crypto';

/** `sha256:` + 64 lowercase hex characters. */
export type Digest = string;

export const DIGEST_RE = /^sha256:[0-9a-f]{64}$/;

export type DestinationKind = 'wasla-host' | 's3-object-lock';

/** What the bytes are; recorded as metadata, never used to locate them. */
export type EvidenceObjectClass = 'evidence-record' | 'audit-segment' | 'artifact';

export interface EvidenceObject {
  digest: Digest;
  bytes: Uint8Array;
  class: EvidenceObjectClass;
  contentType: string;
}

/**
 * Per-destination write result.
 *  - `stored`: this call wrote the object and the destination confirmed it.
 *  - `already-present`: the object was there with identical bytes (idempotent retry).
 *  - `conflict`: something else is stored under this digest; never overwritten,
 *    never retried automatically — an operator must look at it.
 *  - `failed`: the destination did not confirm; safe to retry.
 */
export type WriteStatus = 'stored' | 'already-present' | 'conflict' | 'failed';

export interface RetentionEvidence {
  /** As reported by the destination after the write, not as requested. */
  mode: 'GOVERNANCE' | 'COMPLIANCE';
  retainUntil: string;
}

export interface WriteReceipt {
  destination: string;
  kind: DestinationKind;
  digest: Digest;
  status: WriteStatus;
  /** Where the destination keeps it (path-like key, never a credential). */
  key: string;
  /** S3 version id of the locked version; absent on the WASLA host. */
  versionId?: string;
  /** Object Lock retention read back from the destination; absent on the WASLA host. */
  retention?: RetentionEvidence;
  at: string;
  /** Present on `failed` and `conflict`: why. Never contains credential material. */
  error?: string;
}

export type ReadStatus =
  /** Bytes read and their sha256 equals the digest. */
  | 'intact'
  /** Nothing under this digest. On the WASLA host this means it was deleted. */
  | 'missing'
  /** Bytes read but their sha256 differs. */
  | 'tampered'
  /** S3: the current version is a delete marker; the locked version may still exist (see `detail`). */
  | 'hidden'
  /** The destination could not be asked. */
  | 'failed';

export interface ReadResult {
  destination: string;
  kind: DestinationKind;
  digest: Digest;
  status: ReadStatus;
  /** Only on `intact`. */
  bytes?: Uint8Array;
  detail?: string;
}

export interface HealthCheck {
  name: string;
  ok: boolean;
  detail?: string;
}

export interface DestinationHealth {
  destination: string;
  kind: DestinationKind;
  /** `healthy` only when every check passed. */
  status: 'healthy' | 'down';
  checkedAt: string;
  checks: HealthCheck[];
}

export interface EvidenceDestination {
  readonly id: string;
  readonly kind: DestinationKind;
  /**
   * Who this destination writes as, without the secret: e.g. the POSIX uid
   * and root, or the endpoint + bucket + a hash of the access key id. Two
   * destinations with the same scope share a failure and a compromise domain,
   * so `DualEvidenceStore` refuses that configuration.
   */
  credentialScope(): string;
  put(object: EvidenceObject): Promise<WriteReceipt>;
  /** `versionId` pins the S3 version recorded in an earlier receipt. */
  read(digest: Digest, options?: { versionId?: string }): Promise<ReadResult>;
  health(): Promise<DestinationHealth>;
}

export class EvidenceStoreError extends Error {
  constructor(
    message: string,
    readonly code: 'INVALID_OBJECT' | 'INVALID_CONFIG' | 'RETENTION_NOT_CONFIGURED' | 'JOURNAL_BROKEN',
  ) {
    super(message);
    this.name = 'EvidenceStoreError';
  }
}

export function sha256Digest(bytes: Uint8Array): Digest {
  return `sha256:${createHash('sha256').update(bytes).digest('hex')}`;
}

export function digestHex(digest: Digest): string {
  if (!DIGEST_RE.test(digest)) throw new EvidenceStoreError(`not a sha256 digest: ${String(digest).slice(0, 80)}`, 'INVALID_OBJECT');
  return digest.slice('sha256:'.length);
}

/** Builds an object whose digest is computed here, never trusted from a caller. */
export function evidenceObject(bytes: Uint8Array, cls: EvidenceObjectClass, contentType = 'application/octet-stream'): EvidenceObject {
  return { digest: sha256Digest(bytes), bytes: Uint8Array.from(bytes), class: cls, contentType };
}

/** Throws when a caller-supplied object's digest does not match its bytes. */
export function assertObject(object: EvidenceObject): void {
  digestHex(object.digest);
  const actual = sha256Digest(object.bytes);
  if (actual !== object.digest) {
    throw new EvidenceStoreError(`object digest ${object.digest} does not match its bytes (${actual})`, 'INVALID_OBJECT');
  }
}

/** Error text safe for a receipt: one line, bounded, no URL query strings (which could carry a signature). */
export function safeError(error: unknown): string {
  const raw = error instanceof Error ? `${error.name}: ${error.message}` : String(error);
  return raw.replace(/\?[^\s]*/g, '?…').replace(/\s+/g, ' ').slice(0, 300);
}
