/**
 * Durable state for the control plane.
 *
 * The registry and the evidence ledger used to live only in `Map`s: a restart
 * silently forgot every tool and every evidence record, which made the
 * "available" state a per-process opinion. This store writes one JSON
 * snapshot atomically (temp file + fsync + rename) and refuses to load a
 * snapshot it cannot parse, so a crash either leaves the previous complete
 * snapshot or the new complete one — never half of each.
 *
 * Scope: one process, one file. It is not a database and it does not claim
 * multi-writer safety; the mandate's hosted deployment is what replaces this
 * with a real store, and `docs/TOOL_PLANE.md` says so.
 */

import { closeSync, existsSync, fsyncSync, mkdirSync, openSync, readFileSync, renameSync, writeSync } from 'node:fs';
import { dirname } from 'node:path';
import type { ToolRecord } from './contracts.js';
import type { EvidenceRecord } from './evidence.js';
import type { ApprovalRecord, KillSwitchState } from './control.js';

export interface PlaneSnapshot {
  /** Bumped when the on-disk shape changes; an unknown version is refused. */
  version: 1;
  savedAt: string;
  evidence: EvidenceRecord[];
  records: ToolRecord[];
  /** Kill switch and approvals (`control.ts`). Absent in snapshots written before they existed: kill switch off, no approvals. */
  control?: { killSwitch: KillSwitchState; approvals: ApprovalRecord[] };
  /**
   * The audit log position this state includes: every audited change with
   * `seq <= audit.seq` is in this snapshot, none after it is. Start-up
   * recovery compares it with the log (`server.ts`). Absent in older snapshots.
   */
  audit?: { seq: number; head: string };
  /**
   * Audit outbox: entries for things that already happened (a run that
   * finished, a kill switch that was engaged) whose append failed. Flushed,
   * in order, before the next entry and on start.
   */
  pendingAudit?: Array<Record<string, unknown>>;
}

export class StoreError extends Error {
  constructor(
    message: string,
    readonly code: 'UNREADABLE_SNAPSHOT' | 'UNSUPPORTED_VERSION' | 'WRITE_FAILED',
  ) {
    super(message);
    this.name = 'StoreError';
  }
}

function isSnapshot(value: unknown): value is PlaneSnapshot {
  if (value === null || typeof value !== 'object') return false;
  const candidate = value as Record<string, unknown>;
  return (
    candidate.version === 1 &&
    typeof candidate.savedAt === 'string' &&
    Array.isArray(candidate.evidence) &&
    Array.isArray(candidate.records)
  );
}

export class SnapshotStore {
  /** `beforeSave` is a fault-injection hook (tests): throwing from it is a failed write. */
  constructor(
    private readonly file: string,
    private readonly beforeSave?: () => void,
  ) {}

  /** Returns `null` only when the file does not exist; a corrupt file throws. */
  load(): PlaneSnapshot | null {
    if (!existsSync(this.file)) return null;
    let parsed: unknown;
    try {
      parsed = JSON.parse(readFileSync(this.file, 'utf8'));
    } catch (error) {
      throw new StoreError(`cannot parse ${this.file}: ${(error as Error).message}`, 'UNREADABLE_SNAPSHOT');
    }
    if (!isSnapshot(parsed)) throw new StoreError(`${this.file} is not a tool-plane snapshot`, 'UNREADABLE_SNAPSHOT');
    return parsed;
  }

  save(snapshot: Omit<PlaneSnapshot, 'version' | 'savedAt'>): void {
    const body: PlaneSnapshot = { version: 1, savedAt: new Date().toISOString(), ...snapshot };
    const payload = JSON.stringify(body);
    const dir = dirname(this.file);
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    const tmp = `${this.file}.tmp-${process.pid}-${Date.now()}`;
    try {
      this.beforeSave?.();
      const fd = openSync(tmp, 'w', 0o600);
      try {
        writeSync(fd, payload);
        fsyncSync(fd);
      } finally {
        closeSync(fd);
      }
      renameSync(tmp, this.file);
      // fsync the directory so the rename itself survives a crash.
      const dirFd = openSync(dir, 'r');
      try {
        fsyncSync(dirFd);
      } finally {
        closeSync(dirFd);
      }
    } catch (error) {
      throw new StoreError(`cannot write ${this.file}: ${(error as Error).message}`, 'WRITE_FAILED');
    }
  }
}
