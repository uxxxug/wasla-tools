/**
 * Central audit log for the control plane.
 *
 * The evidence ledger (`evidence.ts`) records facts about *tools* (scans,
 * installs, verified executions). It does not record who asked for what, who
 * approved it, who pulled the kill switch or who cancelled a run, and a
 * refusal leaves no trace in it at all. This log does: every control-plane
 * decision — granted or refused — is one entry.
 *
 * Append-only by construction:
 *  - entries are hash-chained (`prevHash` → `hash`, sha256 over a canonical
 *    encoding), so editing, deleting, reordering or inserting an entry breaks
 *    the chain at that point;
 *  - with a file, each entry is one JSON line written with `O_APPEND` and
 *    fsynced before the call returns, so an acknowledged entry survives a
 *    crash; the file is never rewritten or truncated by this module;
 *  - on start the whole file is re-verified, and a broken chain refuses to
 *    load (`AuditError`), so the plane does not start on top of a tampered
 *    log (fail closed), and a write that fails throws, so the action it would
 *    have recorded does not proceed silently;
 *  - there is no API that removes or edits an entry.
 *
 * What it does not claim: a host administrator can still replace the whole
 * file. Detecting that needs the head hash anchored somewhere the host cannot
 * write (Core's audit log, a WORM bucket) — see `docs/TOOL_PLANE.md` §8. The
 * `head()` accessor and `GET /v1/audit-log` expose exactly the value to anchor.
 *
 * No credential is ever recorded: actors are Core identifiers or the name of
 * the plane credential role (`admin`, `evidence`), never a token.
 */

import { createHash } from 'node:crypto';
import * as nodeFs from 'node:fs';
import { existsSync, mkdirSync, readFileSync } from 'node:fs';
import { dirname } from 'node:path';

export type AuditAction =
  | 'tool.registered'
  | 'tool.transition'
  | 'evidence.posted'
  | 'run.requested'
  | 'run.refused'
  | 'run.finished'
  | 'run.cancel-requested'
  | 'approval.requested'
  | 'approval.granted'
  | 'approval.denied'
  | 'approval.consumed'
  | 'kill-switch.engaged'
  | 'kill-switch.released'
  | 'kill-switch.refused'
  | 'runner.signal-failed'
  /** Start-up or runtime recovery: a torn tail set aside, or audited changes the durable state does not contain. */
  | 'audit.recovered'
  /** Evidence store (replicator): a destination copy missing/tampered/hidden, a conflict, or an audit anchor mismatch. */
  | 'evidence-store.finding';

export type AuditOutcome = 'accepted' | 'refused' | 'completed' | 'failed';

/** Who acted, as far as the plane can tell. Never contains credential material. */
export interface AuditActor {
  /** `core-principal` when Core verified a session; otherwise the plane credential role. */
  kind: 'core-principal' | 'admin-token' | 'evidence-token' | 'system';
  principalId?: string;
  sessionId?: string;
  serviceName?: string | null;
  roles?: string[];
}

export interface AuditEntry {
  seq: number;
  at: string;
  action: AuditAction;
  outcome: AuditOutcome;
  actor: AuditActor;
  /** What the action was about: a run id, plan id, tool id, approval id… */
  subject: string;
  correlationId?: string;
  detail?: Record<string, unknown>;
  prevHash: string;
  hash: string;
}

export type AuditInput = Omit<AuditEntry, 'seq' | 'at' | 'prevHash' | 'hash'>;

export class AuditError extends Error {
  constructor(
    message: string,
    readonly code: 'AUDIT_CHAIN_BROKEN' | 'AUDIT_UNREADABLE' | 'AUDIT_WRITE_FAILED',
  ) {
    super(message);
    this.name = 'AuditError';
  }
}

export const GENESIS = `sha256:${'0'.repeat(64)}`;

/** Deterministic JSON: object keys sorted at every depth, so the hash does not depend on insertion order. */
export function canonical(value: unknown): string {
  if (value === null || typeof value !== 'object') return JSON.stringify(value) ?? 'null';
  if (Array.isArray(value)) return `[${value.map(canonical).join(',')}]`;
  const entries = Object.entries(value as Record<string, unknown>)
    .filter(([, v]) => v !== undefined)
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
  return `{${entries.map(([k, v]) => `${JSON.stringify(k)}:${canonical(v)}`).join(',')}}`;
}

export function entryHash(entry: Omit<AuditEntry, 'hash'>): string {
  return `sha256:${createHash('sha256').update(canonical(entry)).digest('hex')}`;
}

/** Returns the first problem in a chain, or null when every link holds. */
export function chainProblem(entries: AuditEntry[]): string | null {
  let prev = GENESIS;
  for (const [index, entry] of entries.entries()) {
    if (entry.seq !== index + 1) return `entry ${index + 1}: seq ${entry.seq} out of order`;
    if (entry.prevHash !== prev) return `entry ${entry.seq}: prevHash does not match entry ${entry.seq - 1}`;
    const { hash, ...rest } = entry;
    if (entryHash(rest) !== hash) return `entry ${entry.seq}: hash does not match its content`;
    prev = hash;
  }
  return null;
}

/** The file-system calls the log makes, injectable for fault-injection tests (ENOSPC, EIO on fsync…). */
export interface AuditFs {
  openSync: typeof nodeFs.openSync;
  writeSync: (fd: number, data: string | Uint8Array) => number;
  fsyncSync: typeof nodeFs.fsyncSync;
  ftruncateSync: typeof nodeFs.ftruncateSync;
  fstatSync: (fd: number) => { size: number };
  closeSync: typeof nodeFs.closeSync;
}

const REAL_FS: AuditFs = {
  openSync: nodeFs.openSync,
  writeSync: (fd, data) => (typeof data === 'string' ? nodeFs.writeSync(fd, data) : nodeFs.writeSync(fd, data)),
  fsyncSync: nodeFs.fsyncSync,
  ftruncateSync: nodeFs.ftruncateSync,
  fstatSync: (fd) => nodeFs.fstatSync(fd),
  closeSync: nodeFs.closeSync,
};

/** What `new AuditLog()` repaired while opening the file. */
export interface AuditRecovery {
  /** A final line without its newline: a write that never completed, so never acknowledged. */
  tornTail?: { bytes: number; sha256: string; savedAs: string };
}

export interface AuditLogOptions {
  /** JSONL file; when absent the log is in memory only (development, tests). */
  file?: string;
  now?: () => Date;
  /** Fault injection. Defaults to `node:fs`. */
  fs?: Partial<AuditFs>;
}

export class AuditLog {
  private readonly entries: AuditEntry[] = [];
  private readonly file?: string;
  private readonly now: () => Date;
  private readonly fs: AuditFs;
  /** Set when a failed write could not be rolled back: the file may hold a torn line, so nothing more is appended until a restart repairs it. */
  private broken: string | null = null;
  /** What opening the file repaired; the server records it as an `audit.recovered` entry. */
  readonly recovery: AuditRecovery = {};

  constructor(options: AuditLogOptions = {}) {
    this.file = options.file;
    this.now = options.now ?? (() => new Date());
    this.fs = { ...REAL_FS, ...(options.fs ?? {}) };
    if (this.file && existsSync(this.file)) {
      let lines: string[];
      try {
        let raw = readFileSync(this.file);
        // A final line without its newline is a write that never completed:
        // append() acknowledges an entry only after the whole line, newline
        // included, is fsynced. Such bytes were never acknowledged, so they
        // are moved aside (kept, not destroyed) and the file is cut back to
        // the last complete line. Damage anywhere else still fails closed.
        const lastNewline = raw.lastIndexOf(0x0a);
        if (raw.length > 0 && lastNewline !== raw.length - 1) {
          const keep = lastNewline + 1;
          const torn = raw.subarray(keep);
          const savedAs = `${this.file}.torn-${this.now().toISOString().replace(/[:.]/g, '-')}`;
          const saveFd = this.fs.openSync(savedAs, 'wx', 0o600);
          try {
            this.fs.writeSync(saveFd, torn);
            this.fs.fsyncSync(saveFd);
          } finally {
            this.fs.closeSync(saveFd);
          }
          const fd = this.fs.openSync(this.file, 'r+');
          try {
            this.fs.ftruncateSync(fd, keep);
            this.fs.fsyncSync(fd);
          } finally {
            this.fs.closeSync(fd);
          }
          this.recovery.tornTail = { bytes: torn.length, sha256: `sha256:${createHash('sha256').update(torn).digest('hex')}`, savedAs };
          raw = raw.subarray(0, keep);
        }
        lines = raw.toString('utf8').split('\n').filter((line) => line.length > 0);
      } catch (error) {
        throw new AuditError(`cannot read ${this.file}: ${(error as Error).message}`, 'AUDIT_UNREADABLE');
      }
      const parsed: AuditEntry[] = [];
      for (const [index, line] of lines.entries()) {
        try {
          parsed.push(JSON.parse(line) as AuditEntry);
        } catch {
          throw new AuditError(`${this.file}: line ${index + 1} is not JSON; refusing to continue a damaged audit log`, 'AUDIT_UNREADABLE');
        }
      }
      const problem = chainProblem(parsed);
      if (problem) throw new AuditError(`${this.file}: ${problem}; refusing to continue a tampered audit log`, 'AUDIT_CHAIN_BROKEN');
      this.entries.push(...parsed);
    }
  }

  /** Appends one entry. With a file, returns only after the line is fsynced; a write failure throws. */
  append(input: AuditInput): AuditEntry {
    const prev = this.entries[this.entries.length - 1];
    const body: Omit<AuditEntry, 'hash'> = {
      seq: (prev?.seq ?? 0) + 1,
      at: this.now().toISOString(),
      action: input.action,
      outcome: input.outcome,
      actor: { ...input.actor },
      subject: input.subject,
      ...(input.correlationId ? { correlationId: input.correlationId } : {}),
      ...(input.detail ? { detail: JSON.parse(JSON.stringify(input.detail)) as Record<string, unknown> } : {}),
      prevHash: prev?.hash ?? GENESIS,
    };
    const entry: AuditEntry = { ...body, hash: entryHash(body) };
    if (this.broken) throw new AuditError(`audit log needs recovery (restart the plane): ${this.broken}`, 'AUDIT_WRITE_FAILED');
    if (this.file) {
      const fs = this.fs;
      let fd: number | undefined;
      let sizeBefore: number | undefined;
      try {
        mkdirSync(dirname(this.file), { recursive: true, mode: 0o700 });
        fd = fs.openSync(this.file, 'a', 0o600);
        sizeBefore = fs.fstatSync(fd).size;
        const line = `${JSON.stringify(entry)}\n`;
        const written = fs.writeSync(fd, line);
        if (written !== Buffer.byteLength(line)) throw new Error(`short write: ${written} of ${Buffer.byteLength(line)} bytes (disk full?)`);
        fs.fsyncSync(fd);
      } catch (error) {
        // Roll the file back to the last acknowledged entry, so a failed
        // append leaves neither a torn line nor an unacknowledged entry that
        // a later append would chain onto. If even that fails, the log stops
        // accepting entries (fail closed) until a restart repairs the tail.
        const message = (error as Error).message;
        if (fd !== undefined && sizeBefore !== undefined) {
          try {
            fs.ftruncateSync(fd, sizeBefore);
            fs.fsyncSync(fd);
          } catch (rollback) {
            this.broken = `append failed (${message}) and the rollback failed (${(rollback as Error).message})`;
          }
        } else if (fd !== undefined) {
          this.broken = `append failed (${message}) before the file size was known`;
        }
        throw new AuditError(`cannot append to ${this.file}: ${message}`, 'AUDIT_WRITE_FAILED');
      } finally {
        if (fd !== undefined) {
          try {
            fs.closeSync(fd);
          } catch {
            // closing a descriptor we already gave up on
          }
        }
      }
    }
    this.entries.push(entry);
    return entry;
  }

  /** Null while the log accepts entries; otherwise why it stopped. */
  get failure(): string | null {
    return this.broken;
  }

  /** Entries with `seq > after`, at most `limit`. Copies: a caller cannot mutate the log. */
  list(options: { after?: number; limit?: number; subject?: string; action?: AuditAction } = {}): AuditEntry[] {
    const after = options.after ?? 0;
    const limit = Math.min(Math.max(options.limit ?? 100, 1), 1000);
    return this.entries
      .filter((entry) => entry.seq > after)
      .filter((entry) => (options.subject ? entry.subject === options.subject : true))
      .filter((entry) => (options.action ? entry.action === options.action : true))
      .slice(0, limit)
      .map((entry) => JSON.parse(JSON.stringify(entry)) as AuditEntry);
  }

  /**
   * Every entry with `seq > after`, uncapped, in order (copies). For start-up
   * recovery, which must see the whole tail. `seq` is `index + 1` (the chain
   * check enforces it), so this is one slice, not a filtered scan per page.
   */
  since(after: number): AuditEntry[] {
    const start = Number.isInteger(after) && after > 0 ? after : 0;
    return this.entries.slice(start).map((entry) => JSON.parse(JSON.stringify(entry)) as AuditEntry);
  }

  /** Re-verifies the in-memory chain (and, with a file, the bytes on disk). */
  verify(): { ok: boolean; problem: string | null; length: number; head: string } {
    let problem = chainProblem(this.entries);
    if (!problem && this.file && existsSync(this.file)) {
      const onDisk = readFileSync(this.file, 'utf8')
        .split('\n')
        .filter((line) => line.length > 0)
        .map((line) => JSON.parse(line) as AuditEntry);
      problem = chainProblem(onDisk);
      if (!problem && onDisk.length !== this.entries.length) problem = `file has ${onDisk.length} entries, memory ${this.entries.length}`;
      if (!problem && onDisk.length > 0 && onDisk[onDisk.length - 1]!.hash !== this.head()) problem = 'file head differs from memory head';
    }
    return { ok: problem === null, problem, length: this.entries.length, head: this.head() };
  }

  /** The entry with this sequence number (a copy), if any. */
  at(seq: number): AuditEntry | undefined {
    const entry = this.entries[seq - 1];
    return entry ? (JSON.parse(JSON.stringify(entry)) as AuditEntry) : undefined;
  }

  /** Hash of the newest entry: the single value to anchor outside this host. */
  head(): string {
    return this.entries[this.entries.length - 1]?.hash ?? GENESIS;
  }

  get length(): number {
    return this.entries.length;
  }
}
