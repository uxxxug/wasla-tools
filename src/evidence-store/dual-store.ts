/**
 * Writes every evidence object to every configured destination,
 * independently, and reports each destination on its own.
 *
 * Invariants:
 *  - `complete` is true only when EVERY destination acknowledged the digest
 *    (`stored` or `already-present`). One destination succeeding is reported
 *    as `partial`, never as success.
 *  - Destinations are written in parallel and do not wait for, or depend on,
 *    each other: a destination that is down or slow does not stop the other
 *    one from storing the object.
 *  - Retries are safe: objects are keyed by their sha256, each adapter checks
 *    for an existing object before writing, and neither adapter ever
 *    overwrites. Repeating a write is the same object.
 *  - `conflict` (different bytes under the same digest) is never retried and
 *    never overwritten; it stays visible until an operator acts.
 *  - Nothing is lost while a destination is down: the bytes are spooled on
 *    the WASLA host first, and the hash-chained journal records which
 *    destination acknowledged what. `retryPending()` replays only the
 *    destinations that have not acknowledged.
 *  - A journal write that fails throws: the caller must not proceed as if
 *    the evidence were stored.
 *
 * State directory (on the WASLA host, 0700):
 *   journal.jsonl     hash-chained, append-only, fsynced (same canonical
 *                     encoding and chain rule as `audit.ts`)
 *   spool/<64 hex>    bytes not yet acknowledged by every destination
 *
 * A torn final journal line (a crash in the middle of an append) is set
 * aside as `journal.jsonl.torn-<time>` and cut off, exactly as `audit.ts`
 * does; damage anywhere before the last line still refuses to load.
 */

import { closeSync, existsSync, fstatSync, fsyncSync, ftruncateSync, mkdirSync, openSync, readFileSync, renameSync, rmSync, truncateSync, writeFileSync, writeSync } from 'node:fs';
import { join } from 'node:path';
import { canonical } from '../audit.js';
import { createHash, randomUUID } from 'node:crypto';
import {
  assertObject,
  digestHex,
  EvidenceStoreError,
  safeError,
  sha256Digest,
  type DestinationHealth,
  type DestinationKind,
  type Digest,
  type EvidenceDestination,
  type EvidenceObject,
  type EvidenceObjectClass,
  type ReadResult,
  type WriteReceipt,
} from './contracts.js';

export interface RetryPolicy {
  /** Attempts per destination per call, including the first. */
  attempts: number;
  baseDelayMs: number;
  maxDelayMs: number;
}

export interface DualStoreOptions {
  destinations: EvidenceDestination[];
  /** Directory on the WASLA host for the journal and the spool. */
  stateDir: string;
  retry?: RetryPolicy;
  /** Kinds that must be present. Default: one WASLA host and one S3 Object Lock destination. */
  requiredKinds?: DestinationKind[];
  now?: () => Date;
  sleep?: (ms: number) => Promise<void>;
}

/**
 * What an object is, for callers that need to find it again without listing
 * a destination: the audit seq range an audit segment covers, or the
 * evidence record id. Recorded in the journal, never used as a key.
 */
export type ObjectLabel =
  | { kind: 'audit-segment'; from: number; to: number; head: string }
  | { kind: 'evidence-record'; id: string; seq: number };

export type OutcomeState = 'complete' | 'partial' | 'failed' | 'conflict';

export interface StoreOutcome {
  digest: Digest;
  /** True only when every destination acknowledged. */
  complete: boolean;
  state: OutcomeState;
  /** One receipt per configured destination, in configuration order. */
  receipts: WriteReceipt[];
}

export interface DestinationStatus extends DestinationHealth {
  /** Objects this destination has not acknowledged yet (retryable). */
  pending: number;
  /** Objects for which this destination reported a conflict (operator action). */
  conflicts: number;
}

export interface VerifyOutcome {
  digest: Digest;
  /** `agree`: every destination returned intact bytes. `disagree`: at least one did and at least one returned missing/tampered/hidden. */
  agreement: 'agree' | 'disagree' | 'unreadable';
  results: ReadResult[];
}

type JournalBody =
  | { type: 'accepted'; digest: Digest; class: EvidenceObjectClass; contentType: string; size: number; label?: ObjectLabel }
  | { type: 'receipt'; receipt: WriteReceipt };

interface JournalEntry {
  seq: number;
  at: string;
  body: JournalBody;
  prevHash: string;
  hash: string;
}

const GENESIS = `sha256:${'0'.repeat(64)}`;
const ACK = new Set<WriteReceipt['status']>(['stored', 'already-present']);

function journalHash(entry: Omit<JournalEntry, 'hash'>): string {
  return `sha256:${createHash('sha256').update(canonical(entry)).digest('hex')}`;
}

export class DualEvidenceStore {
  private readonly destinations: EvidenceDestination[];
  private readonly retry: RetryPolicy;
  private readonly now: () => Date;
  private readonly sleep: (ms: number) => Promise<void>;
  private readonly journalFile: string;
  private readonly spoolDir: string;
  private readonly entries: JournalEntry[] = [];
  /** digest -> accepted metadata */
  private readonly accepted = new Map<Digest, Extract<JournalBody, { type: 'accepted' }>>();
  /** `${digest} ${destination}` -> latest receipt */
  private readonly latest = new Map<string, WriteReceipt>();
  /** Set when a failed append could not be rolled back: no further append is attempted. */
  private broken: string | null = null;
  private retrying: Promise<StoreOutcome[]> | null = null;
  /** A torn final journal line set aside at load, if any. */
  readonly recovery: { tornTail?: { bytes: number; savedAs: string } } = {};

  constructor(options: DualStoreOptions) {
    const ids = new Set<string>();
    const scopes = new Map<string, string>();
    if (options.destinations.length < 2) throw new EvidenceStoreError('evidence storage needs at least two independent destinations', 'INVALID_CONFIG');
    for (const d of options.destinations) {
      if (ids.has(d.id)) throw new EvidenceStoreError(`duplicate destination id ${d.id}`, 'INVALID_CONFIG');
      ids.add(d.id);
      const scope = d.credentialScope();
      const other = scopes.get(scope);
      if (other) throw new EvidenceStoreError(`destinations ${other} and ${d.id} share one credential scope; each destination needs its own keys/permissions`, 'INVALID_CONFIG');
      scopes.set(scope, d.id);
    }
    for (const kind of options.requiredKinds ?? ['wasla-host', 's3-object-lock']) {
      if (!options.destinations.some((d) => d.kind === kind)) throw new EvidenceStoreError(`no ${kind} destination configured`, 'INVALID_CONFIG');
    }
    this.destinations = [...options.destinations];
    this.retry = options.retry ?? { attempts: 3, baseDelayMs: 200, maxDelayMs: 2000 };
    if (!Number.isInteger(this.retry.attempts) || this.retry.attempts < 1) throw new EvidenceStoreError('retry.attempts must be >= 1', 'INVALID_CONFIG');
    this.now = options.now ?? (() => new Date());
    this.sleep = options.sleep ?? ((ms) => new Promise((r) => setTimeout(r, ms)));
    mkdirSync(options.stateDir, { recursive: true, mode: 0o700 });
    this.journalFile = join(options.stateDir, 'journal.jsonl');
    this.spoolDir = join(options.stateDir, 'spool');
    mkdirSync(this.spoolDir, { recursive: true, mode: 0o700 });
    this.load();
  }

  private load(): void {
    if (!existsSync(this.journalFile)) return;
    let raw = readFileSync(this.journalFile, 'utf8');
    if (raw.length > 0 && !raw.endsWith('\n')) {
      // A crash during an append leaves an unterminated last line. It was
      // never acknowledged to a caller (append returns after the fsync of the
      // whole line), so it is set aside for inspection and cut off.
      const cut = raw.lastIndexOf('\n') + 1;
      const torn = raw.slice(cut);
      const savedAs = `${this.journalFile}.torn-${this.now().toISOString().replace(/[:.]/g, '-')}-${randomUUID().slice(0, 8)}`;
      writeFileSync(savedAs, torn, { mode: 0o600 });
      truncateSync(this.journalFile, Buffer.byteLength(raw.slice(0, cut)));
      this.recovery.tornTail = { bytes: Buffer.byteLength(torn), savedAs };
      raw = raw.slice(0, cut);
    }
    const lines = raw.split('\n').filter((l) => l.length > 0);
    let prev = GENESIS;
    for (const [index, line] of lines.entries()) {
      let entry: JournalEntry;
      try {
        entry = JSON.parse(line) as JournalEntry;
      } catch {
        throw new EvidenceStoreError(`journal line ${index + 1} is not JSON`, 'JOURNAL_BROKEN');
      }
      const { hash, ...rest } = entry;
      if (entry.seq !== index + 1 || entry.prevHash !== prev || journalHash(rest) !== hash) {
        throw new EvidenceStoreError(`journal chain broken at line ${index + 1}; refusing to continue a tampered journal`, 'JOURNAL_BROKEN');
      }
      prev = hash;
      this.apply(entry);
    }
  }

  private apply(entry: JournalEntry): void {
    this.entries.push(entry);
    if (entry.body.type === 'accepted') this.accepted.set(entry.body.digest, entry.body);
    else this.latest.set(`${entry.body.receipt.digest} ${entry.body.receipt.destination}`, entry.body.receipt);
  }

  private append(body: JournalBody): void {
    if (this.broken) throw new EvidenceStoreError(`evidence journal unusable: ${this.broken}`, 'JOURNAL_BROKEN');
    const prev = this.entries.at(-1);
    const rest = { seq: (prev?.seq ?? 0) + 1, at: this.now().toISOString(), body: JSON.parse(JSON.stringify(body)) as JournalBody, prevHash: prev?.hash ?? GENESIS };
    const entry: JournalEntry = { ...rest, hash: journalHash(rest) };
    let fd: number | undefined;
    let before: number | undefined;
    try {
      fd = openSync(this.journalFile, 'a', 0o600);
      before = fstatSync(fd).size;
      const line = `${JSON.stringify(entry)}\n`;
      if (writeSync(fd, line) !== Buffer.byteLength(line)) throw new Error('short write');
      fsyncSync(fd);
    } catch (error) {
      // Roll a partial line back so the next append does not land after it.
      if (fd !== undefined && before !== undefined) {
        try {
          ftruncateSync(fd, before);
          fsyncSync(fd);
        } catch (rollback) {
          this.broken = `append failed and could not be rolled back: ${safeError(rollback)}`;
        }
      }
      throw new EvidenceStoreError(`cannot append to the evidence journal: ${safeError(error)}`, 'JOURNAL_BROKEN');
    } finally {
      if (fd !== undefined) closeSync(fd);
    }
    this.apply(entry);
  }

  private spoolPath(digest: Digest): string {
    return join(this.spoolDir, digestHex(digest));
  }

  private spool(object: EvidenceObject): void {
    const path = this.spoolPath(object.digest);
    if (existsSync(path) && sha256Digest(readFileSync(path)) === object.digest) return;
    const tmp = `${path}.tmp-${process.pid}-${randomUUID()}`;
    const fd = openSync(tmp, 'w', 0o600);
    try {
      writeSync(fd, object.bytes);
      fsyncSync(fd);
    } finally {
      closeSync(fd);
    }
    renameSync(tmp, path);
    const dirFd = openSync(this.spoolDir, 'r');
    try {
      fsyncSync(dirFd);
    } finally {
      closeSync(dirFd);
    }
  }

  private async putWithRetry(destination: EvidenceDestination, object: EvidenceObject): Promise<WriteReceipt> {
    let receipt: WriteReceipt | undefined;
    for (let attempt = 1; attempt <= this.retry.attempts; attempt += 1) {
      try {
        receipt = await destination.put(object);
      } catch (error) {
        receipt = { destination: destination.id, kind: destination.kind, digest: object.digest, status: 'failed', key: '', at: this.now().toISOString(), error: safeError(error) };
      }
      // A receipt for another digest or destination is a lie; never accept it as an acknowledgement.
      if (receipt.digest !== object.digest || receipt.destination !== destination.id) {
        receipt = { ...receipt, destination: destination.id, kind: destination.kind, digest: object.digest, status: 'conflict', error: `destination answered for ${receipt.destination}/${receipt.digest}` };
      }
      if (receipt.status !== 'failed') break;
      if (attempt < this.retry.attempts) await this.sleep(Math.min(this.retry.maxDelayMs, this.retry.baseDelayMs * 2 ** (attempt - 1)));
    }
    return receipt!;
  }

  private outcome(digest: Digest, receipts: WriteReceipt[]): StoreOutcome {
    const acked = receipts.filter((r) => ACK.has(r.status)).length;
    const state: OutcomeState = receipts.some((r) => r.status === 'conflict')
      ? 'conflict'
      : acked === receipts.length
        ? 'complete'
        : acked > 0
          ? 'partial'
          : 'failed';
    return { digest, complete: state === 'complete', state, receipts };
  }

  private async writeTo(object: EvidenceObject, targets: EvidenceDestination[]): Promise<StoreOutcome> {
    const fresh = await Promise.all(targets.map((d) => this.putWithRetry(d, object)));
    for (const receipt of fresh) this.append({ type: 'receipt', receipt });
    const receipts = this.destinations.map((d) => this.latest.get(`${object.digest} ${d.id}`)!);
    const result = this.outcome(object.digest, receipts);
    if (result.complete) rmSync(this.spoolPath(object.digest), { force: true });
    return result;
  }

  /** Stores one object on every destination. Throws only on an invalid object or a journal failure. */
  async put(object: EvidenceObject, label?: ObjectLabel): Promise<StoreOutcome> {
    assertObject(object);
    this.spool(object);
    if (!this.accepted.has(object.digest)) {
      this.append({ type: 'accepted', digest: object.digest, class: object.class, contentType: object.contentType, size: object.bytes.byteLength, ...(label ? { label } : {}) });
    }
    return this.writeTo(object, this.destinations);
  }

  /** Digests some destination has not acknowledged and has not reported a conflict for. */
  pending(): Array<{ digest: Digest; destinations: string[] }> {
    const out: Array<{ digest: Digest; destinations: string[] }> = [];
    for (const digest of this.accepted.keys()) {
      const missing = this.destinations
        .filter((d) => {
          const r = this.latest.get(`${digest} ${d.id}`);
          return !r || r.status === 'failed';
        })
        .map((d) => d.id);
      if (missing.length > 0) out.push({ digest, destinations: missing });
    }
    return out;
  }

  conflicts(): WriteReceipt[] {
    return [...this.latest.values()].filter((r) => r.status === 'conflict');
  }

  /** True when this digest was accepted (spooled and journaled) at some point. */
  has(digest: Digest): boolean {
    return this.accepted.has(digest);
  }

  /** Accepted objects, oldest first, optionally of one class, with their label. */
  objects(cls?: EvidenceObjectClass): Array<{ digest: Digest; class: EvidenceObjectClass; label?: ObjectLabel }> {
    return [...this.accepted.values()]
      .filter((m) => !cls || m.class === cls)
      .map((m) => ({ digest: m.digest, class: m.class, ...(m.label ? { label: structuredClone(m.label) } : {}) }));
  }

  /**
   * Reads one object back, preferring the given destination kind (the WORM
   * copy for restores), and returns the first intact bytes with the
   * destination they came from. `null` when no destination holds it intact.
   */
  async readIntact(digest: Digest, prefer: DestinationKind = 's3-object-lock'): Promise<{ bytes: Uint8Array; destination: string; results: ReadResult[] } | null> {
    const { results } = await this.verify(digest);
    const ordered = [...results].sort((a, b) => Number(b.kind === prefer) - Number(a.kind === prefer));
    const hit = ordered.find((r) => r.status === 'intact' && r.bytes && sha256Digest(r.bytes) === digest);
    return hit ? { bytes: hit.bytes!, destination: hit.destination, results } : null;
  }

  /**
   * Replays pending writes to the destinations that have not acknowledged
   * them. Single-flight: a call while one is running returns the running one,
   * so a scheduler tick and a manual call never write the same object twice
   * concurrently.
   */
  retryPending(): Promise<StoreOutcome[]> {
    if (!this.retrying) {
      this.retrying = this.retryPendingOnce().finally(() => {
        this.retrying = null;
      });
    }
    return this.retrying;
  }

  private async retryPendingOnce(): Promise<StoreOutcome[]> {
    const results: StoreOutcome[] = [];
    for (const { digest, destinations } of this.pending()) {
      const meta = this.accepted.get(digest)!;
      const path = this.spoolPath(digest);
      const bytes = existsSync(path) ? readFileSync(path) : null;
      if (!bytes || sha256Digest(bytes) !== digest) {
        // The local copy is gone or altered; recover it from a destination that holds it intact.
        const source = await this.firstIntact(digest);
        if (!source) {
          results.push(this.outcome(digest, this.destinations.map((d) => this.latest.get(`${digest} ${d.id}`) ?? this.missingReceipt(d, digest, 'spool copy lost and no destination holds the object'))));
          continue;
        }
        this.spool({ digest, bytes: source, class: meta.class, contentType: meta.contentType });
      }
      const object: EvidenceObject = { digest, bytes: new Uint8Array(readFileSync(path)), class: meta.class, contentType: meta.contentType };
      results.push(await this.writeTo(object, this.destinations.filter((d) => destinations.includes(d.id))));
    }
    return results;
  }

  private missingReceipt(d: EvidenceDestination, digest: Digest, error: string): WriteReceipt {
    return { destination: d.id, kind: d.kind, digest, status: 'failed', key: '', at: this.now().toISOString(), error };
  }

  private async firstIntact(digest: Digest): Promise<Uint8Array | null> {
    for (const d of this.destinations) {
      const r = this.latest.get(`${digest} ${d.id}`);
      if (!r || !ACK.has(r.status)) continue;
      let read: ReadResult;
      try {
        read = await d.read(digest, r.versionId ? { versionId: r.versionId } : {});
      } catch {
        continue;
      }
      if (read.status === 'intact' && read.bytes && sha256Digest(read.bytes) === digest) return read.bytes;
    }
    return null;
  }

  /** Health of each destination, each on its own, with its backlog. No combined verdict. */
  async health(): Promise<DestinationStatus[]> {
    const pending = this.pending();
    const conflicts = this.conflicts();
    return Promise.all(
      this.destinations.map(async (d) => {
        let h: DestinationHealth;
        try {
          h = await d.health();
        } catch (error) {
          h = { destination: d.id, kind: d.kind, status: 'down', checkedAt: this.now().toISOString(), checks: [{ name: 'health call', ok: false, detail: safeError(error) }] };
        }
        return {
          ...h,
          pending: pending.filter((p) => p.destinations.includes(d.id)).length,
          conflicts: conflicts.filter((c) => c.destination === d.id).length,
        };
      }),
    );
  }

  /** Reads one object from every destination (pinned to the acknowledged version) and compares. */
  async verify(digest: Digest): Promise<VerifyOutcome> {
    const results = await Promise.all(
      this.destinations.map(async (d) => {
        const r = this.latest.get(`${digest} ${d.id}`);
        try {
          return await d.read(digest, r?.versionId ? { versionId: r.versionId } : {});
        } catch (error) {
          return { destination: d.id, kind: d.kind, digest, status: 'failed', detail: safeError(error) } as ReadResult;
        }
      }),
    );
    const intact = results.filter((r) => r.status === 'intact').length;
    const bad = results.filter((r) => r.status === 'missing' || r.status === 'tampered' || r.status === 'hidden').length;
    const agreement = intact === results.length ? 'agree' : intact > 0 && bad > 0 ? 'disagree' : 'unreadable';
    return { digest, agreement, results };
  }

  /**
   * Re-reads every object a destination acknowledged and reports what is no
   * longer intact there: `missing` (deleted), `tampered`, `hidden` (S3 delete
   * marker). This is the detection half of delete/tamper resistance on the
   * WASLA host, and a check that the WORM copy is still readable.
   */
  async audit(): Promise<{ checked: number; findings: ReadResult[] }> {
    const findings: ReadResult[] = [];
    let checked = 0;
    for (const digest of this.accepted.keys()) {
      for (const d of this.destinations) {
        const r = this.latest.get(`${digest} ${d.id}`);
        if (!r || !ACK.has(r.status)) continue;
        checked += 1;
        // One destination that cannot be asked is a finding for that
        // destination, not a reason to skip the rest of the audit.
        const read = await this.safeRead(d, digest, r.versionId);
        if (read.status !== 'intact') findings.push(read);
        else if (d.kind === 's3-object-lock' && r.versionId) {
          // The pinned version is intact; also report a delete marker hiding it.
          const current = await this.safeRead(d, digest);
          if (current.status === 'hidden') findings.push(current);
        }
      }
    }
    return { checked, findings };
  }

  private async safeRead(d: EvidenceDestination, digest: Digest, versionId?: string): Promise<ReadResult> {
    try {
      return await d.read(digest, versionId ? { versionId } : {});
    } catch (error) {
      return { destination: d.id, kind: d.kind, digest, status: 'failed', detail: safeError(error) };
    }
  }

  /** Last receipt per destination for one digest (copies). */
  receipts(digest: Digest): WriteReceipt[] {
    return this.destinations.flatMap((d) => {
      const r = this.latest.get(`${digest} ${d.id}`);
      return r ? [structuredClone(r)] : [];
    });
  }

  /** Head of the journal chain (to anchor, like the audit head). */
  journalHead(): string {
    return this.entries.at(-1)?.hash ?? GENESIS;
  }
}
