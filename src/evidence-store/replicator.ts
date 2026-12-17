/**
 * Replicates what the plane already committed locally to the evidence store,
 * in the background, and checks it afterwards.
 *
 * The plane's local state (`state.json` for the evidence ledger, `audit.log`
 * for the audit chain) stays the write-ahead source of truth: a request is
 * never blocked on, or failed by, a remote destination. The replicator
 * catches up from that local state, so nothing committed is skipped by a
 * crash, an outage or a restart — on start it reconciles the whole ledger by
 * digest, and the audit anchor cursor is recovered from the journal labels.
 *
 * One tick, single-flight (a tick never overlaps the previous one):
 *   1. reconcile: every ledger record not yet accepted by the store is put
 *      (content-addressed, so a repeat is `already-present`, never a copy);
 *   2. anchor: the audit entries after the last anchored seq are stored as
 *      one contiguous segment, labelled with its seq range and head hash;
 *   3. `retryPending()` for destinations that have not acknowledged;
 *   4. every `auditEvery` ticks: `audit()` (deleted / tampered / hidden
 *      copies), and `verifyAuditAnchors()` (local audit log against the
 *      anchored copies — this is what detects a local log rewritten with a
 *      valid, recomputed chain, which `AuditLog.verify()` cannot see).
 * New findings and conflicts are reported once each through `report`, which
 * the server turns into `evidence-store.finding` audit entries.
 *
 * Limits (see docs/EVIDENCE_STORAGE.md §6): the journal that lists the
 * anchors lives on this host. An attacker who controls the host can delete
 * the journal and the local log together; the locked segments still exist on
 * the WORM destination, but finding them without the journal needs a
 * ListBucket permission the writer deliberately does not have.
 */

import type { AuditEntry } from '../audit.js';
import type { EvidenceRecord } from '../evidence.js';
import { safeError, type Digest, type ReadResult, type WriteReceipt } from './contracts.js';
import type { DestinationStatus, DualEvidenceStore } from './dual-store.js';
import { auditEntriesFromSegment, auditSegmentObject, evidenceRecordObject } from './index.js';

export interface ReplicatorFinding {
  type: 'destination-finding' | 'conflict' | 'anchor-mismatch' | 'anchor-unreadable' | 'tick-failed';
  digest?: Digest;
  destination?: string;
  status?: string;
  seq?: number;
  detail?: string;
}

export interface ReplicatorOptions {
  store: DualEvidenceStore;
  ledger: { all(): readonly EvidenceRecord[] };
  audit: { readonly length: number; list(options: { after?: number; limit?: number }): AuditEntry[] };
  /** Called once per new finding. Must not throw (the server's recordOrQueue does not). */
  report: (finding: ReplicatorFinding) => void;
  /** Tick interval. Default 30 s. */
  intervalMs?: number;
  /** Run `audit()` and `verifyAuditAnchors()` every n-th tick (and on the first). Default 10. */
  auditEvery?: number;
  /** Most audit entries per segment. Default 1000. */
  segmentMax?: number;
  now?: () => Date;
}

export interface AnchorCheck {
  /** Anchored segments compared. */
  segments: number;
  /** Anchored entries compared with the local log. */
  entries: number;
  /** Local entries that differ from, or are missing against, the anchored copy. */
  mismatches: Array<{ seq: number; anchored: string; local: string | null }>;
  /** Segments no destination returned intact. */
  unreadable: Digest[];
}

export interface TickReport {
  at: string;
  ok: boolean;
  error?: string;
  /** Ledger records put this tick. */
  replicated: number;
  /** Audit seq range anchored this tick. */
  anchored: { from: number; to: number } | null;
  /** Highest audit seq anchored so far. */
  anchoredTo: number;
  retried: number;
  /** `complete` count among this tick's writes; anything else stays pending. */
  complete: number;
  audited: { checked: number; findings: number } | null;
  anchors: Omit<AnchorCheck, 'mismatches'> & { mismatches: number } | null;
}

export class EvidenceReplicator {
  private readonly store: DualEvidenceStore;
  private readonly options: ReplicatorOptions;
  private readonly now: () => Date;
  private readonly reported = new Set<string>();
  /** Ledger records [0, replicatedUpTo) are known to be accepted by the store. */
  private replicatedUpTo = 0;
  private ticks = 0;
  private running: Promise<TickReport> | null = null;
  private timer: NodeJS.Timeout | null = null;
  private last: TickReport | null = null;

  constructor(options: ReplicatorOptions) {
    this.options = options;
    this.store = options.store;
    this.now = options.now ?? (() => new Date());
  }

  /** Highest audit seq covered by an accepted segment (recovered from the journal after a restart). */
  anchoredTo(): number {
    let to = 0;
    for (const o of this.store.objects('audit-segment')) {
      if (o.label?.kind === 'audit-segment' && o.label.to > to) to = o.label.to;
    }
    return to;
  }

  status(): { running: boolean; intervalMs: number; lastTick: TickReport | null } {
    return { running: this.timer !== null, intervalMs: this.options.intervalMs ?? 30_000, lastTick: this.last ? structuredClone(this.last) : null };
  }

  start(): void {
    if (this.timer) return;
    void this.tick();
    this.timer = setInterval(() => void this.tick(), this.options.intervalMs ?? 30_000);
    this.timer.unref();
  }

  /** Stops the schedule and waits for a running tick to finish. */
  async stop(): Promise<void> {
    if (this.timer) clearInterval(this.timer);
    this.timer = null;
    if (this.running) await this.running.catch(() => undefined);
  }

  /** One pass. Single-flight: a call during a running tick returns that tick. */
  tick(): Promise<TickReport> {
    if (!this.running) {
      this.running = this.tickOnce().finally(() => {
        this.running = null;
      });
    }
    return this.running;
  }

  private once(key: string, finding: ReplicatorFinding): void {
    if (this.reported.has(key)) return;
    this.reported.add(key);
    try {
      this.options.report(finding);
    } catch {
      // reporting must not stop replication; the finding is still in status()
    }
  }

  private async tickOnce(): Promise<TickReport> {
    const at = this.now().toISOString();
    const report: TickReport = { at, ok: true, replicated: 0, anchored: null, anchoredTo: 0, retried: 0, complete: 0, audited: null, anchors: null };
    const outcomes: Array<{ complete: boolean; receipts: WriteReceipt[] }> = [];
    try {
      // 1. reconcile the ledger by digest
      const records = this.options.ledger.all();
      for (let i = this.replicatedUpTo; i < records.length; i += 1) {
        const record = records[i]!;
        const object = evidenceRecordObject(record);
        if (!this.store.has(object.digest)) {
          outcomes.push(await this.store.put(object, { kind: 'evidence-record', id: record.id, seq: i + 1 }));
          report.replicated += 1;
        }
        this.replicatedUpTo = i + 1;
      }
      // 2. anchor the audit tail
      const from = this.anchoredTo() + 1;
      if (this.options.audit.length >= from) {
        const entries = this.options.audit.list({ after: from - 1, limit: this.options.segmentMax ?? 1000 });
        if (entries.length > 0 && entries[0]!.seq === from) {
          const to = entries.at(-1)!.seq;
          outcomes.push(await this.store.put(auditSegmentObject(entries), { kind: 'audit-segment', from, to, head: entries.at(-1)!.hash }));
          report.anchored = { from, to };
        }
      }
      report.anchoredTo = this.anchoredTo();
      // 3. replay what a destination has not acknowledged
      const retried = await this.store.retryPending();
      report.retried = retried.length;
      outcomes.push(...retried);
      report.complete = outcomes.filter((o) => o.complete).length;
      for (const c of this.store.conflicts()) {
        this.once(`conflict ${c.digest} ${c.destination}`, { type: 'conflict', digest: c.digest, destination: c.destination, status: c.status, ...(c.error ? { detail: c.error } : {}) });
      }
      // 4. periodic re-read
      if (this.ticks % (this.options.auditEvery ?? 10) === 0) {
        const audited = await this.store.audit();
        report.audited = { checked: audited.checked, findings: audited.findings.length };
        for (const f of audited.findings) this.reportRead(f);
        const anchors = await this.verifyAuditAnchors();
        report.anchors = { segments: anchors.segments, entries: anchors.entries, unreadable: anchors.unreadable, mismatches: anchors.mismatches.length };
        for (const m of anchors.mismatches) {
          this.once(`anchor ${m.seq} ${m.local}`, { type: 'anchor-mismatch', seq: m.seq, detail: `local audit entry ${m.seq} is ${m.local ?? 'missing'}, the anchored copy is ${m.anchored}` });
        }
        for (const d of anchors.unreadable) this.once(`anchor-unreadable ${d}`, { type: 'anchor-unreadable', digest: d });
        if (anchors.mismatches.length > 0) report.ok = false;
      }
    } catch (error) {
      report.ok = false;
      report.error = safeError(error);
      this.once(`tick-failed ${report.error}`, { type: 'tick-failed', detail: report.error });
    } finally {
      this.ticks += 1;
    }
    if (outcomes.some((o) => !o.complete)) report.ok = false;
    this.last = report;
    return report;
  }

  private reportRead(f: ReadResult): void {
    // A destination that cannot be asked right now is a health matter
    // (`health()`, the tick report), not evidence of deletion or tampering.
    if (f.status === 'failed') return;
    this.once(`read ${f.digest} ${f.destination} ${f.status}`, { type: 'destination-finding', digest: f.digest, destination: f.destination, status: f.status, ...(f.detail ? { detail: f.detail } : {}) });
  }

  /**
   * Compares every anchored audit entry with the local log, entry by entry.
   * The anchored copy is read from the WORM destination first. A local log
   * that was rewritten — even with a valid recomputed chain — or shortened
   * shows up as a mismatch at the first altered seq.
   */
  async verifyAuditAnchors(): Promise<AnchorCheck> {
    const out: AnchorCheck = { segments: 0, entries: 0, mismatches: [], unreadable: [] };
    for (const o of this.store.objects('audit-segment')) {
      const read = await this.store.readIntact(o.digest, 's3-object-lock');
      if (!read) {
        out.unreadable.push(o.digest);
        continue;
      }
      out.segments += 1;
      const anchored = auditEntriesFromSegment(read.bytes);
      const local = this.options.audit.list({ after: anchored[0]!.seq - 1, limit: anchored.length });
      for (const [i, entry] of anchored.entries()) {
        out.entries += 1;
        const mine = local[i];
        if (!mine || mine.seq !== entry.seq || mine.hash !== entry.hash) {
          out.mismatches.push({ seq: entry.seq, anchored: entry.hash, local: mine && mine.seq === entry.seq ? mine.hash : null });
        }
      }
    }
    return out;
  }

  /** Per-destination health plus the replicator's own state; no combined verdict. */
  async health(): Promise<{ destinations: DestinationStatus[]; replicator: ReturnType<EvidenceReplicator['status']>; anchoredTo: number }> {
    return { destinations: await this.store.health(), replicator: this.status(), anchoredTo: this.anchoredTo() };
  }
}
