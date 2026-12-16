/**
 * Evidence gate.
 *
 * Section 7 of the mandate: a system may not announce success unless it has
 * received verifiable proof from the executing source, and "requested",
 * "started", "completed" and "verified" are four distinct facts.
 *
 * This module makes that structural: a success claim is a value that carries
 * the evidence id it rests on, and the ledger can prove the evidence exists,
 * belongs to the same artifact digest, and has not been forged or replayed.
 */

import { createHash, randomUUID } from 'node:crypto';

export type EvidenceKind =
  | 'source-identified'
  | 'scan'
  | 'install'
  | 'healthcheck'
  | 'execution'
  | 'operator'
  | 'refusal';

export type EvidencePhase = 'requested' | 'started' | 'completed' | 'verified';

export interface EvidenceRecord {
  id: string;
  kind: EvidenceKind;
  phase: EvidencePhase;
  /** Tool id or run id this evidence is about. */
  subject: string;
  /** Artifact digest the evidence speaks about; `null` for operator/refusal records. */
  artifactDigest: string | null;
  /** Who produced it: an adapter id, a runner id, or a human handle. */
  issuer: string;
  /** ISO-8601. */
  at: string;
  /** Structured, reviewable payload. Must never contain secret values. */
  payload: Record<string, unknown>;
  /** sha256 of the previous record plus this record's canonical body (see `hashVersion`). */
  hash: string;
  prevHash: string | null;
  /**
   * Hash format. Absent = v1 (legacy): `sha256(canonical(body) ‖ prevHash)`, where the body
   * omits `id`. `2` = v2: `sha256("wasla-evidence-v2\n" ‖ canonical({id, ...body}) ‖ prevHash)`.
   * v1 bound neither the id nor the format, so swapping ids between records went undetected (F-18).
   * New records are always v2; v1 is accepted only as a prefix of the chain, never after a v2 record.
   */
  hashVersion?: 2;
}

/** Domain separator for v2 hashes: a v1 body can never collide with a v2 body. */
const V2_DOMAIN = 'wasla-evidence-v2\n';

type HashedBody = Omit<EvidenceRecord, 'hash' | 'prevHash' | 'hashVersion'>;

function bodyOf(record: EvidenceRecord): HashedBody {
  return {
    id: record.id,
    kind: record.kind,
    phase: record.phase,
    subject: record.subject,
    artifactDigest: record.artifactDigest,
    issuer: record.issuer,
    at: record.at,
    payload: record.payload,
  };
}

/** Exported for tests and for an off-host verifier; the ledger is the only writer. */
export function evidenceHash(body: HashedBody, prevHash: string | null, version: 1 | 2): string {
  if (version === 2) {
    return createHash('sha256').update(V2_DOMAIN).update(canonical(body)).update(prevHash ?? '').digest('hex');
  }
  const { id: _id, ...v1 } = body;
  return createHash('sha256').update(canonical(v1)).update(prevHash ?? '').digest('hex');
}

export class EvidenceError extends Error {
  constructor(
    message: string,
    readonly code:
      | 'UNKNOWN_EVIDENCE'
      | 'DIGEST_MISMATCH'
      | 'PHASE_NOT_VERIFIED'
      | 'CHAIN_BROKEN'
      | 'FORBIDDEN_FIELD'
      | 'UNVERIFIABLE_CLAIM',
  ) {
    super(message);
    this.name = 'EvidenceError';
  }
}

/** Fields that must never reach an evidence payload. */
const FORBIDDEN_KEYS = /^(password|passphrase|secret|token|api[_-]?key|private[_-]?key|credential|authorization)$/i;

function assertNoSecrets(value: unknown, path = '$'): void {
  if (value === null || typeof value !== 'object') return;
  for (const [key, child] of Object.entries(value as Record<string, unknown>)) {
    if (FORBIDDEN_KEYS.test(key)) {
      throw new EvidenceError(`secret-bearing key "${key}" at ${path}`, 'FORBIDDEN_FIELD');
    }
    assertNoSecrets(child, `${path}.${key}`);
  }
}

function canonical(value: unknown): string {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonical).join(',')}]`;
  const entries = Object.keys(value as Record<string, unknown>)
    .sort()
    .map((key) => `${JSON.stringify(key)}:${canonical((value as Record<string, unknown>)[key])}`);
  return `{${entries.join(',')}}`;
}

export interface AppendInput {
  kind: EvidenceKind;
  phase: EvidencePhase;
  subject: string;
  artifactDigest: string | null;
  issuer: string;
  at?: string;
  payload?: Record<string, unknown>;
}

export interface LedgerOptions {
  /** Records restored from a durable snapshot, oldest first. */
  records?: readonly EvidenceRecord[];
  /** Called after every append so a durable store can persist the new state. */
  onChange?: () => void;
}

/**
 * Append-only ledger. `verify()` recomputes the whole chain, so deleting,
 * reordering or editing any record is detectable, and (v2) so is swapping ids between records.
 * **Not detectable on the host alone:** whoever controls the snapshot file can recompute the
 * whole chain (F-18 / T-8). That needs an anchor of the chain head off the host or a key held
 * off the host; neither exists yet, so F-18 stays open. Restoring from a snapshot
 * re-verifies the chain before the ledger is usable: a corrupted file is
 * refused, never trusted.
 */
export class EvidenceLedger {
  private readonly records: EvidenceRecord[] = [];
  private readonly byId = new Map<string, EvidenceRecord>();

  constructor(private readonly options: LedgerOptions = {}) {
    for (const record of options.records ?? []) {
      if (this.byId.has(record.id)) throw new EvidenceError(`duplicate evidence id ${record.id}`, 'CHAIN_BROKEN');
      this.records.push(record);
      this.byId.set(record.id, record);
    }
    if (this.records.length > 0) this.verify();
  }

  append(input: AppendInput): EvidenceRecord {
    return this.commit(this.prepare(input));
  }

  /**
   * Validates and builds the record `append` would add (id, hash, link to
   * the current tail) without adding it. The server audits exactly this
   * record first and then calls `commit` (write-ahead).
   */
  prepare(input: AppendInput): EvidenceRecord {
    const payload = structuredClone(input.payload ?? {});
    assertNoSecrets(payload);
    const prev = this.records.at(-1) ?? null;
    const body: HashedBody = {
      id: `ev-${randomUUID()}`,
      kind: input.kind,
      phase: input.phase,
      subject: input.subject,
      artifactDigest: input.artifactDigest,
      issuer: input.issuer,
      at: input.at ?? new Date().toISOString(),
      payload,
    };
    const prevHash = prev?.hash ?? null;
    return { ...body, hash: evidenceHash(body, prevHash, 2), prevHash, hashVersion: 2 };
  }

  /** Adds a prepared record. Refuses one prepared against an older tail (it would break the chain). */
  commit(record: EvidenceRecord): EvidenceRecord {
    const tail = this.records.at(-1)?.hash ?? null;
    if (record.prevHash !== tail) throw new EvidenceError(`record ${record.id} was prepared against another chain tail`, 'CHAIN_BROKEN');
    if (this.byId.has(record.id)) throw new EvidenceError(`duplicate evidence id ${record.id}`, 'CHAIN_BROKEN');
    this.records.push(record);
    this.byId.set(record.id, record);
    this.options.onChange?.();
    return record;
  }

  get(id: string): EvidenceRecord {
    const found = this.byId.get(id);
    if (!found) throw new EvidenceError(`unknown evidence ${id}`, 'UNKNOWN_EVIDENCE');
    return found;
  }

  all(): readonly EvidenceRecord[] {
    return this.records;
  }

  /** Deep copy for a durable snapshot; callers cannot mutate the live chain. */
  snapshot(): EvidenceRecord[] {
    return this.records.map((record) => ({
      ...record,
      payload: structuredClone(record.payload),
    }));
  }

  /** Throws on the first structural defect; returns the record count on success. */
  verify(): number {
    let prevHash: string | null = null;
    let seenV2 = false;
    for (const [index, record] of this.records.entries()) {
      if (record.prevHash !== prevHash) {
        throw new EvidenceError(`chain broken at ${index}: prevHash mismatch`, 'CHAIN_BROKEN');
      }
      const version = record.hashVersion === undefined ? 1 : record.hashVersion;
      if (version !== 1 && version !== 2) {
        throw new EvidenceError(`record ${record.id} has unknown hash version`, 'CHAIN_BROKEN');
      }
      if (version === 1 && seenV2) {
        throw new EvidenceError(`chain broken at ${index}: legacy v1 record after a v2 record`, 'CHAIN_BROKEN');
      }
      if (version === 2) seenV2 = true;
      const expected = evidenceHash(bodyOf(record), prevHash, version);
      if (expected !== record.hash) {
        throw new EvidenceError(`record ${record.id} hash mismatch`, 'CHAIN_BROKEN');
      }
      prevHash = record.hash;
    }
    return this.records.length;
  }

  /**
   * The only sanctioned way to claim a verified outcome. Returns the evidence
   * record that the claim rests on, or throws — there is no boolean overload,
   * because a "success with no evidence" must be impossible to express.
   */
  assertVerified(input: {
    subject: string;
    artifactDigest: string;
    evidenceId: string;
    /** Digest the caller measured on the artifact it actually ran. */
    measuredDigest: string;
  }): EvidenceRecord {
    const record = this.get(input.evidenceId);
    if (record.subject !== input.subject) {
      throw new EvidenceError(
        `evidence ${record.id} belongs to ${record.subject}, not ${input.subject}`,
        'UNVERIFIABLE_CLAIM',
      );
    }
    if (record.artifactDigest !== input.artifactDigest) {
      throw new EvidenceError(
        `evidence ${record.id} speaks about ${record.artifactDigest}, claim about ${input.artifactDigest}`,
        'DIGEST_MISMATCH',
      );
    }
    if (input.measuredDigest !== record.artifactDigest) {
      throw new EvidenceError(
        `measured artifact ${input.measuredDigest} is not the evidenced artifact`,
        'DIGEST_MISMATCH',
      );
    }
    if (record.phase !== 'verified') {
      throw new EvidenceError(
        `evidence ${record.id} is "${record.phase}", not "verified"`,
        'PHASE_NOT_VERIFIED',
      );
    }
    return record;
  }
}
