/**
 * Retention configuration for the WORM destination.
 *
 * How long evidence must be kept is a legal decision for the owner, not an
 * engineering default. This module therefore has NO default: an absent,
 * empty or malformed value is a start-up error (`RETENTION_NOT_CONFIGURED`),
 * never a silent fallback to some number of days. Nothing in this repository
 * sets a production value (`docs/EVIDENCE_STORAGE.md` §5).
 *
 * Two shapes, both explicit:
 *  - `bucket-default`: the bucket's own Object Lock default retention rule
 *    decides (set by the owner on the bucket). The adapter sends no retention
 *    headers, refuses to report healthy while the bucket has no default rule,
 *    and refuses to call a write `stored` unless the object it wrote carries a
 *    retention read back from the server.
 *  - `per-object`: every write asks for `mode` and `retainUntil = now + days`.
 *    The value comes from configuration only.
 */

import { EvidenceStoreError } from './contracts.js';

export type LockMode = 'GOVERNANCE' | 'COMPLIANCE';

export type RetentionConfig =
  | { source: 'bucket-default' }
  | { source: 'per-object'; mode: LockMode; retainForDays: number };

/** Upper bound only to reject typos (e.g. a timestamp pasted as days); not a policy. */
const MAX_DAYS = 36_500;

export function validateRetention(config: unknown): RetentionConfig {
  if (config === null || typeof config !== 'object') {
    throw new EvidenceStoreError('WORM retention is not configured (owner decision; there is no default)', 'RETENTION_NOT_CONFIGURED');
  }
  const c = config as Record<string, unknown>;
  if (c.source === 'bucket-default') return { source: 'bucket-default' };
  if (c.source === 'per-object') {
    if (c.mode !== 'GOVERNANCE' && c.mode !== 'COMPLIANCE') {
      throw new EvidenceStoreError(`retention mode must be GOVERNANCE or COMPLIANCE, got ${JSON.stringify(c.mode)}`, 'RETENTION_NOT_CONFIGURED');
    }
    const days = c.retainForDays;
    if (typeof days !== 'number' || !Number.isInteger(days) || days < 1 || days > MAX_DAYS) {
      throw new EvidenceStoreError(`retainForDays must be an integer in 1..${MAX_DAYS}, got ${JSON.stringify(days)}`, 'RETENTION_NOT_CONFIGURED');
    }
    return { source: 'per-object', mode: c.mode, retainForDays: days };
  }
  throw new EvidenceStoreError(`retention source must be "bucket-default" or "per-object", got ${JSON.stringify(c.source)}`, 'RETENTION_NOT_CONFIGURED');
}

/**
 * Reads `<prefix>RETENTION_SOURCE`, `<prefix>RETENTION_MODE`,
 * `<prefix>RETENTION_DAYS`. Every value must be present for its shape;
 * nothing is filled in.
 */
export function retentionFromEnv(env: Record<string, string | undefined>, prefix = 'WASLA_EVIDENCE_S3_'): RetentionConfig {
  const source = env[`${prefix}RETENTION_SOURCE`]?.trim();
  if (!source) {
    throw new EvidenceStoreError(`${prefix}RETENTION_SOURCE is not set: WORM retention is an owner decision and has no default`, 'RETENTION_NOT_CONFIGURED');
  }
  if (source === 'bucket-default') return validateRetention({ source });
  const daysRaw = env[`${prefix}RETENTION_DAYS`]?.trim();
  return validateRetention({
    source,
    mode: env[`${prefix}RETENTION_MODE`]?.trim(),
    retainForDays: daysRaw && /^\d+$/.test(daysRaw) ? Number(daysRaw) : daysRaw,
  });
}

export function retainUntil(config: Extract<RetentionConfig, { source: 'per-object' }>, now: Date): string {
  return new Date(now.getTime() + config.retainForDays * 86_400_000).toISOString();
}
