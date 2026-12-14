/**
 * Tool registry.
 *
 * Section 5.3 of the mandate: a searchable registry that separates "a tool is
 * in the repository" from "a tool is available to use". The state machine is
 * the separation: `accepted` means reviewed, `available` means proven to run,
 * and the gap between them cannot be crossed without evidence.
 */

import type { ScanReport, ToolManifest, ToolRecord, ToolState, ToolKind } from './contracts.js';
import { EvidenceError, EvidenceLedger } from './evidence.js';
import { validateManifest } from './validate.js';

export class RegistryError extends Error {
  constructor(
    message: string,
    readonly code:
      | 'DUPLICATE_ID'
      | 'UNKNOWN_TOOL'
      | 'ILLEGAL_TRANSITION'
      | 'EVIDENCE_REQUIRED'
      | 'DIGEST_UNCHANGED'
      | 'TERMINAL_STATE'
      | 'ACTOR_REQUIRED'
      | 'ACTOR_UNAUTHORIZED'
      | 'INVALID_MANIFEST',
  ) {
    super(message);
    this.name = 'RegistryError';
  }
}

/**
 * Allowed transitions. Each target lists the evidence kinds that must exist for
 * the same tool id before the transition is accepted.
 */
export const TRANSITIONS: Record<ToolState, Partial<Record<ToolState, EvidenceKind[]>>> = {
  discovered: { scanning: ['source-identified'], removed: ['operator'] },
  scanning: { accepted: ['scan'], rejected: ['scan'], removed: ['operator'] },
  accepted: { installed: ['install'], rejected: ['operator'], removed: ['operator'] },
  installed: { available: ['healthcheck'], removed: ['operator'] },
  available: { disabled: ['operator'], removed: ['operator'] },
  disabled: { available: ['healthcheck'], removed: ['operator'] },
  rejected: {},
  removed: {},
};

type EvidenceKind = 'source-identified' | 'scan' | 'install' | 'healthcheck' | 'execution' | 'operator' | 'refusal';

export interface SearchQuery {
  text?: string;
  kind?: ToolKind;
  state?: ToolState | ToolState[];
  /** Return tools whose licence verdict is at most this risk. */
  maxRisk?: 'low' | 'medium' | 'high' | 'critical';
  capability?: string;
}

export interface ListDiscrepancy {
  id: string;
  claim: string;
  why: string;
}

export interface RegistryOptions {
  /**
   * Actors allowed to justify an `operator` transition (removal, rejection).
   * Empty means no one is: an operator action is refused until the deployment
   * names the humans who may take it. Fail-closed, like every other gate here.
   */
  operators?: string[];
  /** Called after every mutation so a durable store can persist the new state. */
  onChange?: () => void;
}

export class ToolRegistry {
  private readonly records = new Map<string, ToolRecord>();
  private readonly operators: Set<string>;

  constructor(
    private readonly ledger: EvidenceLedger,
    private readonly options: RegistryOptions = {},
  ) {
    this.operators = new Set(options.operators ?? []);
  }

  /**
   * Registers a manifest, but only a valid one. Validation runs before the
   * record is inserted, so a refused manifest leaves no half-registered state.
   */
  register(manifest: ToolManifest): ToolRecord {
    this.checkRegister(manifest);
    const record: ToolRecord = {
      manifest,
      state: 'discovered',
      evidenceIds: [],
      history: [],
    };
    this.records.set(manifest.id, record);
    this.options.onChange?.();
    return record;
  }

  /**
   * Throws exactly what `register` would throw, and changes nothing. The
   * server calls it before writing the audit entry, so a refused manifest is
   * audited as refused and an accepted one is audited before it exists.
   */
  checkRegister(manifest: ToolManifest): void {
    const problems = (() => {
      try {
        validateManifest(manifest);
        return [] as string[];
      } catch (error) {
        return (error as { problems?: string[] }).problems ?? [String(error)];
      }
    })();
    if (problems.length > 0) {
      throw new RegistryError(`invalid manifest for ${String((manifest as { id?: string }).id)}: ${problems[0]}`, 'INVALID_MANIFEST');
    }
    if (this.records.has(manifest.id)) {
      throw new RegistryError(`tool ${manifest.id} is already registered`, 'DUPLICATE_ID');
    }
  }

  /**
   * Restores records from a durable snapshot. Each manifest is re-validated
   * and every evidence id it points at must exist: a snapshot that lost
   * evidence is refused rather than silently downgraded.
   */
  restore(records: readonly ToolRecord[]): void {
    for (const candidate of records) {
      const copy: ToolRecord = {
        manifest: candidate.manifest,
        state: candidate.state,
        evidenceIds: [...candidate.evidenceIds],
        history: [...candidate.history],
        ...(candidate.scan ? { scan: candidate.scan } : {}),
      };
      validateManifest(copy.manifest);
      if (this.records.has(copy.manifest.id)) {
        throw new RegistryError(`duplicate id ${copy.manifest.id} in snapshot`, 'DUPLICATE_ID');
      }
      for (const evidenceId of copy.evidenceIds) this.ledger.get(evidenceId);
      this.records.set(copy.manifest.id, copy);
    }
  }

  get(id: string): ToolRecord {
    const record = this.records.get(id);
    if (!record) throw new RegistryError(`unknown tool ${id}`, 'UNKNOWN_TOOL');
    return record;
  }

  /**
   * Moves a tool to `next`, recording the evidence that justifies it.
   *
   * The transition is refused when:
   *  - the pair is not in TRANSITIONS;
   *  - the required evidence kind is absent;
   *  - the evidence belongs to another tool;
   *  - for `install`, the evidenced digest differs from the manifest digest.
   */
  transition(input: {
    id: string;
    to: ToolState;
    evidenceId: string;
    actor: string;
    at?: string;
    scan?: ScanReport;
  }): ToolRecord {
    const { record, evidence } = this.checkTransition(input);
    const from = record.state;
    record.state = input.to;
    record.evidenceIds.push(evidence.id);
    record.history.push({
      at: input.at ?? new Date().toISOString(),
      from,
      to: input.to,
      evidenceId: evidence.id,
      actor: input.actor,
    });
    if (input.scan) record.scan = input.scan;
    if (input.to === 'rejected') record.scan = input.scan ?? record.scan;
    this.options.onChange?.();
    return record;
  }

  /** Throws exactly what `transition` would throw, and changes nothing (see `checkRegister`). */
  checkTransition(input: { id: string; to: ToolState; evidenceId: string; actor: string }): { record: ToolRecord; evidence: ReturnType<EvidenceLedger['get']> } {
    const record = this.get(input.id);
    const allowed = TRANSITIONS[record.state][input.to];
    if (!allowed) {
      throw new RegistryError(
        `${record.state} -> ${input.to} is not an allowed transition for ${input.id}`,
        'ILLEGAL_TRANSITION',
      );
    }
    if (typeof input.actor !== 'string' || input.actor.trim().length === 0) {
      throw new RegistryError('every transition needs the actor who took it', 'ACTOR_REQUIRED');
    }
    const evidence = this.ledger.get(input.evidenceId);
    if (evidence.kind === 'operator' && !this.operators.has(input.actor)) {
      throw new RegistryError(
        `actor "${input.actor}" is not an authorized operator for ${input.id}`,
        'ACTOR_UNAUTHORIZED',
      );
    }
    if (evidence.subject !== input.id) {
      throw new RegistryError(
        `evidence ${evidence.id} belongs to ${evidence.subject}, not ${input.id}`,
        'EVIDENCE_REQUIRED',
      );
    }
    if (!allowed.includes(evidence.kind as EvidenceKind)) {
      throw new RegistryError(
        `${record.state} -> ${input.to} needs ${allowed.join('|')}, got ${evidence.kind}`,
        'EVIDENCE_REQUIRED',
      );
    }
    if (evidence.kind === 'install' && evidence.artifactDigest !== record.manifest.source.digest) {
      throw new RegistryError(
        `install evidence is for ${evidence.artifactDigest}, manifest claims ${record.manifest.source.digest}`,
        'EVIDENCE_REQUIRED',
      );
    }
    if ((input.to === 'available' || input.to === 'installed' || input.to === 'scanning') && evidence.phase !== 'verified') {
      throw new RegistryError(
        `${record.state} -> ${input.to} needs verified evidence, got ${evidence.phase}`,
        'EVIDENCE_REQUIRED',
      );
    }
    if (input.to === 'accepted' && evidence.phase !== 'verified') {
      throw new RegistryError(
        `${record.state} -> accepted needs a verified scan, got ${evidence.phase}`,
        'EVIDENCE_REQUIRED',
      );
    }
    if (input.to === 'scanning' && evidence.artifactDigest !== record.manifest.source.digest) {
      throw new RegistryError(
        `source evidence is for ${evidence.artifactDigest}, manifest claims ${record.manifest.source.digest}`,
        'EVIDENCE_REQUIRED',
      );
    }
    return { record, evidence };
  }

  /**
   * Only `available` is usable. `disabled` exists to take a tool out of
   * service without destroying its record: a disabled tool must never be
   * selected by the planner or executed.
   */
  isUsable(record: ToolRecord): boolean {
    return record.state === 'available';
  }

  /** True when the record may be selected for execution. */
  static usable(record: ToolRecord): boolean {
    return record.state === 'available';
  }

  list(query: SearchQuery = {}): ToolRecord[] {
    const states = query.state === undefined ? undefined : Array.isArray(query.state) ? query.state : [query.state];
    return [...this.records.values()].filter((record) => {
      if (query.kind && record.manifest.kind !== query.kind) return false;
      if (states && !states.includes(record.state)) return false;
      if (query.capability && !record.manifest.capabilities.some((capability) => capability.name === query.capability)) {
        return false;
      }
      if (query.maxRisk && record.scan) {
        const order = ['low', 'medium', 'high', 'critical'];
        const recordRisk = record.scan.verdict === 'pass' ? 'low' : record.scan.verdict === 'review' ? 'high' : 'critical';
        if (order.indexOf(recordRisk) > order.indexOf(query.maxRisk)) return false;
      }
      if (query.text) {
        const haystack = [
          record.manifest.id,
          record.manifest.name,
          record.manifest.capabilities.map((capability) => capability.name).join(' '),
          record.manifest.source.license,
        ]
          .join(' ')
          .toLowerCase();
        if (!haystack.includes(query.text.toLowerCase())) return false;
      }
      return true;
    });
  }

  /**
   * Section 5.1/5.3: the gap between "present in the repository" and "usable"
   * must be reportable, not implied. This lists every record whose own manifest
   * claims something its evidence does not support.
   */
  discrepancies(): ListDiscrepancy[] {
    const out: ListDiscrepancy[] = [];
    for (const record of this.records.values()) {
      const { manifest, state } = record;
      if (state === 'accepted' && !record.scan) {
        out.push({ id: manifest.id, claim: 'accepted', why: 'no scan report stored on the record' });
      }
      if ((state === 'installed' || state === 'available') && !record.evidenceIds.length) {
        out.push({ id: manifest.id, claim: state, why: 'no evidence ids recorded' });
      }
      if (state === 'available' && !record.history.some((entry) => entry.to === 'available')) {
        out.push({ id: manifest.id, claim: 'available', why: 'no transition into available' });
      }
      if (manifest.localPatches.length > 0 && !record.scan) {
        out.push({ id: manifest.id, claim: 'patched locally', why: 'no scan of the patched artifact' });
      }
    }
    return out;
  }

  /** Verifies every evidence record the registry points at, then the chain. */
  audit(): { records: number; chainLength: number } {
    for (const record of this.records.values()) {
      for (const evidenceId of record.evidenceIds) this.ledger.get(evidenceId);
    }
    const chainLength = this.ledger.verify();
    return { records: this.records.size, chainLength };
  }
}

export { EvidenceError };
