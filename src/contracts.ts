/**
 * Tool Plane contracts.
 *
 * Every externally sourced tool is described by a manifest whose claims are
 * separable from its evidence. A manifest is a *claim*; nothing in it is
 * trusted until the registry holds evidence for the state it is asserted in.
 */

import type { RunInitiator } from './identity.js';

export type ToolKind =
  | 'oci-image'
  | 'wasm'
  | 'cli'
  | 'npm'
  | 'pypi'
  | 'mcp'
  | 'http-openapi'
  | 'connector';

export const TOOL_KINDS: readonly ToolKind[] = [
  'oci-image',
  'wasm',
  'cli',
  'npm',
  'pypi',
  'mcp',
  'http-openapi',
  'connector',
];

/**
 * Lifecycle states. `rejected` and `removed` are terminal for the current
 * record; re-introduction creates a new record with its own evidence chain.
 */
export type ToolState =
  | 'discovered'
  | 'scanning'
  | 'accepted'
  | 'installed'
  | 'available'
  | 'disabled'
  | 'rejected'
  | 'removed';

/** JSON-schema subset actually enforced by `validateContract`. */
export interface JsonSchema {
  type?: 'object' | 'array' | 'string' | 'number' | 'integer' | 'boolean' | 'null';
  properties?: Record<string, JsonSchema>;
  required?: string[];
  additionalProperties?: boolean;
  items?: JsonSchema;
  enum?: Array<string | number | boolean | null>;
  minLength?: number;
  minimum?: number;
  maximum?: number;
  description?: string;
}

/** A named, machine-checkable capability. Tools are selected by this, never by name. */
export interface CapabilityContract {
  /** Stable capability id, e.g. `text.extract`. */
  name: string;
  /** Semver of the contract itself, not of the tool. */
  version: string;
  input: JsonSchema;
  output: JsonSchema;
  /**
   * `none` — pure function; `read` — reads caller data; `write` — mutates
   * caller-owned state; `external` — acts on a third party.
   */
  sideEffects: 'none' | 'read' | 'write' | 'external';
}

export type RiskClass = 'low' | 'medium' | 'high' | 'critical';

/** What the tool claims about itself. All fields are claims, not facts. */
export interface ToolManifest {
  /** Stable id: `<source-owner>/<name>`. */
  id: string;
  name: string;
  kind: ToolKind;
  version: string;
  /** Upstream source of truth. */
  source: {
    url: string;
    /** Commit, tag or digest that identifies the exact bytes. */
    ref: string;
    /** sha256 of the artifact as published upstream. */
    digest: string;
    license: string;
    vendor: string;
  };
  capabilities: CapabilityContract[];
  /** Runtime needs: memory, cpu, binaries, network destinations. */
  runtime: {
    memoryMb: number;
    cpus: number;
    /** Empty means "no outbound network". */
    network: string[];
    /** Paths the tool needs to write, relative to its sandbox root. */
    writablePaths: string[];
    privileged: boolean;
  };
  /** Secrets the tool needs, by logical name. Never values. */
  secrets: Array<{ name: string; required: boolean; scope: string }>;
  /** Local modifications relative to upstream, as file paths. */
  localPatches: string[];
  /** Tests the tool ships or that were written locally. */
  tests: Array<{ name: string; command: string; lastResult?: 'pass' | 'fail' | 'unknown' }>;
  /** ISO date the tool was first ingested. */
  ingestedAt: string;
}

/** Result of a scan: license, vulnerabilities, dependency and supply-chain facts. */
export interface ScanReport {
  licenseSpdx: string;
  licenseCompatible: boolean;
  vulnerabilities: { critical: number; high: number; medium: number; low: number };
  dependencyCount: number;
  /** Pinned-dependency violation names, if any. */
  unpinnedDependencies: string[];
  /** Outcome the policy derives from this report. */
  verdict: 'pass' | 'review' | 'block';
  notes: string[];
}

/** Isolation profile derived from risk, not chosen by the tool. */
export interface IsolationProfile {
  risk: RiskClass;
  memoryMb: number;
  cpus: number;
  pids: number;
  /** `none` | `egress-allowlist` | `host`. */
  network: 'none' | 'egress-allowlist' | 'host';
  networkAllowlist: string[];
  /** `read-only` | `workspace` — no host mounts beyond the sandbox root. */
  filesystem: 'read-only' | 'workspace';
  /** Secret logical names this tool may receive; empty means none. */
  secrets: string[];
  /** True when a human must approve before first run. */
  requiresHumanApproval: boolean;
  /** True when the tool may never be exposed to end users. */
  internalOnly: boolean;
  reasons: string[];
}

export interface ToolRecord {
  manifest: ToolManifest;
  state: ToolState;
  /** Hash-chained evidence ids backing the current state, oldest first. */
  evidenceIds: string[];
  /** Candidate ids considered, for audit. */
  history: Array<{ at: string; from: ToolState; to: ToolState; evidenceId: string; actor: string }>;
  /** Derived, cached from the last scan. */
  scan?: ScanReport;
}

export interface TaskSpec {
  id: string;
  /** Verifiable statement of what must be true when the task ends. */
  goal: string;
  steps: Array<{
    capability: string;
    input: unknown;
    timeoutMs?: number;
    retries?: number;
  }>;
  /** Hard ceiling on total wall time. */
  budgetMs?: number;
}

export interface PlanStep {
  index: number;
  capability: string;
  toolId: string | null;
  isolation: IsolationProfile | null;
  timeoutMs: number;
  retries: number;
  fallbackToolIds: string[];
  reason: string;
}

export interface ExecutionPlan {
  id: string;
  taskId: string;
  createdAt: string;
  steps: PlanStep[];
  /** Rejections recorded while planning, so a decision trail exists even for a plan that cannot run. */
  refusals: Array<{ capability: string; reason: string }>;
}

export type RunStatus =
  | 'planned'
  | 'running'
  | 'verified'
  | 'failed'
  | 'blocked'
  | 'unresolved'
  /** Stopped by `POST /v1/runs/:id/cancel` or by the kill switch; never verified. */
  | 'cancelled';

export interface StepRun {
  index: number;
  capability: string;
  toolId: string | null;
  attempts: Array<{
    toolId: string;
    startedAt: string;
    endedAt: string;
    outcome: 'completed' | 'failed' | 'timeout' | 'invalid-output' | 'refused' | 'cancelled';
    detail: string;
  }>;
  output?: unknown;
  /** True only when the output was validated against the contract AND the executor returned verifiable evidence. */
  verified: boolean;
}

export interface RunRecord {
  id: string;
  planId: string;
  status: RunStatus;
  startedAt: string;
  endedAt?: string;
  steps: StepRun[];
  /** Final output of the last verified step, if any. */
  result?: unknown;
  failure?: string;
  /** Core principal that started the run, as Core confirmed it (`identity.ts`). Absent only outside production when no Core is configured. */
  initiator?: RunInitiator;
  /** Trace id of the request that started the run (Core's `x-correlation-id` rule); forwarded to the runner and recorded in evidence. */
  correlationId?: string;
  /** Set when the run was asked to stop: by whom (Core principal id or plane credential role), why, and when. */
  cancellation?: { requestedAt: string; by: string; reason: string; killSwitch: boolean };
  /** Approvals this run used (`control.ts`), in the order they were first used. */
  approvals?: string[];
}
