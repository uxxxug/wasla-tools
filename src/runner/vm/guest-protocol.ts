/**
 * Host side of the guest wire protocol (`guest/rootfs/agent.py` is the guest side).
 *
 * The host never talks to a running guest over a network: one job goes in on
 * a read-only virtio block device, one result comes out on a second, writable
 * one, after the VM has stopped. Both carry
 *
 *     8 bytes magic | 8 bytes big-endian length | UTF-8 JSON
 *
 * padded to whole MiB so Firecracker sees a sector-aligned disk. The result is
 * parsed defensively: a guest is untrusted code's neighbour, so anything that
 * does not match the shape below is a failed run, never a success.
 */

import { readFileSync, writeFileSync } from 'node:fs';

export const JOB_MAGIC = Buffer.from('WASLAJ01', 'ascii');
export const RESULT_MAGIC = Buffer.from('WASLAR01', 'ascii');
const MIB = 1024 * 1024;

export interface GuestJob {
  v: 1;
  runId: string;
  instanceId: string;
  capability: string;
  artifact: { name: string; b64: string; digest: string };
  interpreter?: string;
  args: string[];
  input: unknown;
  timeoutMs: number;
  maxOutputBytes: number;
  tmpfsMb: number;
  pids: number;
  /** memory.max of the tool's cgroup v2 leaf inside the guest (MiB); the agent refuses a job without it. */
  toolMemoryMb: number;
  workspace: boolean;
  egress?: { listenPort: number; vsockPort: number };
  /**
   * Seccomp program the agent installs on the tool user after the privilege
   * drop and before exec (risk T-15): the same compiled cBPF the bwrap sandbox
   * loads (`seccomp.ts`). The agent refuses a job without it.
   */
  toolSeccomp: { name: string; digest: string; b64: string };
}

export interface GuestFacts {
  kernelRelease: string;
  kernelVersion: string | null;
  bootId: string | null;
  cmdline: string | null;
  cpus: number | null;
  memTotalKb: number | null;
  interfaces: string[];
  rootReadOnly: boolean;
  pid: number;
}

/** What the guest agent read back from the tool's cgroup leaf after the run. */
export interface GuestToolLimits {
  memoryMaxBytes: number;
  memoryPeakBytes: number | null;
  oomEvents: number;
  oomKills: number;
  pidsMax: number;
  pidsLimitHits: number;
}

/** What the agent observed of the tool's own seccomp state (`/proc/<tool pid>/status`) right after exec. */
export interface GuestToolSeccomp {
  name: string;
  digest: string;
  /** `Seccomp:` field; 2 is SECCOMP_MODE_FILTER. */
  mode: number | null;
  filters: number | null;
  noNewPrivs: number | null;
}

export type GuestStatus = 'exited' | 'timeout' | 'output-limit' | 'artifact-mismatch' | 'spawn-failed' | 'agent-error';

export interface GuestResult {
  v: 1;
  status: GuestStatus;
  runId?: string;
  instanceId?: string;
  artifactDigest?: string;
  artifactDigestAfter?: string;
  guest?: GuestFacts;
  exitCode?: number | null;
  signal?: number | null;
  stdout?: Buffer;
  stdoutBytes?: number;
  stderrTail?: string;
  toolUid?: number;
  durationMs?: number;
  agentMs?: number;
  limits?: GuestToolLimits;
  toolSeccomp?: GuestToolSeccomp;
  detail?: string;
  error?: string;
}

function frame(magic: Buffer, payload: Buffer, minBytes = 0): Buffer {
  const head = Buffer.alloc(16);
  magic.copy(head, 0);
  head.writeBigUInt64BE(BigInt(payload.length), 8);
  const size = Math.max(minBytes, Math.ceil((16 + payload.length) / MIB) * MIB);
  const out = Buffer.alloc(size);
  head.copy(out, 0);
  payload.copy(out, 16);
  return out;
}

/** Writes the job drive image. */
export function writeJobDrive(path: string, job: GuestJob): number {
  const bytes = frame(JOB_MAGIC, Buffer.from(JSON.stringify(job), 'utf8'));
  writeFileSync(path, bytes, { mode: 0o400 });
  return bytes.length;
}

/** Bytes the output drive needs to hold a result with `maxOutputBytes` of stdout (base64 + facts + stderr). */
export function outputDriveBytes(maxOutputBytes: number): number {
  const need = 16 + Math.ceil((maxOutputBytes * 4) / 3) + 256 * 1024;
  return Math.ceil(need / MIB) * MIB;
}

/** Creates a zeroed output drive. A drive still zero after the run means the agent never reported. */
export function writeOutputDrive(path: string, maxOutputBytes: number): number {
  const size = outputDriveBytes(maxOutputBytes);
  writeFileSync(path, Buffer.alloc(size), { mode: 0o600 });
  return size;
}

const STATUSES: readonly GuestStatus[] = ['exited', 'timeout', 'output-limit', 'artifact-mismatch', 'spawn-failed', 'agent-error'];

function str(v: unknown): string | undefined {
  return typeof v === 'string' ? v : undefined;
}
function int(v: unknown): number | undefined {
  return typeof v === 'number' && Number.isInteger(v) ? v : undefined;
}

/** Parses the output drive. Throws with a reason when there is no well-formed result. */
export function readResultDrive(path: string): GuestResult {
  const bytes = readFileSync(path);
  return parseResult(bytes);
}

export function parseResult(bytes: Buffer): GuestResult {
  if (bytes.length < 16 || !bytes.subarray(0, 8).equals(RESULT_MAGIC)) throw new Error('guest wrote no result (output drive has no result header)');
  const length = Number(bytes.readBigUInt64BE(8));
  if (length <= 0 || 16 + length > bytes.length) throw new Error('guest result length out of range');
  let raw: Record<string, unknown>;
  try {
    raw = JSON.parse(bytes.subarray(16, 16 + length).toString('utf8')) as Record<string, unknown>;
  } catch {
    throw new Error('guest result is not JSON');
  }
  if (!raw || typeof raw !== 'object' || raw.v !== 1) throw new Error('guest result has an unknown version');
  const status = raw.status as GuestStatus;
  if (!STATUSES.includes(status)) throw new Error(`guest result has unknown status ${String(raw.status)}`);
  const g = raw.guest as Record<string, unknown> | undefined;
  let guest: GuestFacts | undefined;
  if (g && typeof g === 'object') {
    guest = {
      kernelRelease: str(g.kernelRelease) ?? '',
      kernelVersion: str(g.kernelVersion) ?? null,
      bootId: str(g.bootId) ?? null,
      cmdline: str(g.cmdline) ?? null,
      cpus: int(g.cpus) ?? null,
      memTotalKb: int(g.memTotalKb) ?? null,
      interfaces: Array.isArray(g.interfaces) ? g.interfaces.filter((x): x is string => typeof x === 'string') : [],
      rootReadOnly: g.rootReadOnly === true,
      pid: int(g.pid) ?? -1,
    };
  }
  const l = raw.limits as Record<string, unknown> | undefined;
  let limits: GuestToolLimits | undefined;
  if (l && typeof l === 'object') {
    const memoryMaxBytes = int(l.memoryMaxBytes);
    const pidsMax = int(l.pidsMax);
    if (memoryMaxBytes !== undefined && pidsMax !== undefined) {
      limits = {
        memoryMaxBytes,
        memoryPeakBytes: int(l.memoryPeakBytes) ?? null,
        oomEvents: int(l.oomEvents) ?? 0,
        oomKills: int(l.oomKills) ?? 0,
        pidsMax,
        pidsLimitHits: int(l.pidsLimitHits) ?? 0,
      };
    }
  }
  const sc = raw.toolSeccomp as Record<string, unknown> | undefined;
  let toolSeccomp: GuestToolSeccomp | undefined;
  if (sc && typeof sc === 'object') {
    const digest = str(sc.digest);
    if (digest !== undefined) {
      toolSeccomp = { name: str(sc.name) ?? '', digest, mode: int(sc.mode) ?? null, filters: int(sc.filters) ?? null, noNewPrivs: int(sc.noNewPrivs) ?? null };
    }
  }
  const b64 = str(raw.stdoutB64);
  return {
    v: 1,
    status,
    runId: str(raw.runId),
    instanceId: str(raw.instanceId),
    artifactDigest: str(raw.artifactDigest),
    artifactDigestAfter: str(raw.artifactDigestAfter),
    guest,
    exitCode: raw.exitCode === null ? null : int(raw.exitCode),
    signal: raw.signal === null ? null : int(raw.signal),
    stdout: b64 !== undefined ? Buffer.from(b64, 'base64') : undefined,
    stdoutBytes: int(raw.stdoutBytes),
    stderrTail: str(raw.stderrTail),
    toolUid: int(raw.toolUid),
    durationMs: int(raw.durationMs),
    agentMs: int(raw.agentMs),
    ...(limits ? { limits } : {}),
    ...(toolSeccomp ? { toolSeccomp } : {}),
    detail: str(raw.detail),
    error: str(raw.error),
  };
}
