/**
 * Destination 2: an external S3-compatible bucket with Object Lock (WORM).
 *
 * Written against the S3 API only (SigV4, path-style), so the same adapter
 * talks to any S3-compatible store that implements Object Lock. It never
 * calls DeleteObject, PutObjectRetention, PutObjectLegalHold or any bucket
 * configuration API: the credential it is given should not be able to either
 * (`docs/EVIDENCE_STORAGE.md` §4 has the least-privilege policy).
 *
 * A receipt says `stored` only after all of:
 *  1. a conditional PUT (`If-None-Match: *`) whose payload sha256 is signed
 *     (`x-amz-content-sha256`) and whose MD5 is declared (`Content-MD5`), so
 *     the server rejects bytes that changed in transit;
 *  2. the server returned a version id;
 *  3. the object's retention, read back from the server for that version, is
 *     present (and, for per-object retention, not shorter than requested);
 *  4. the version, read back, hashes to the digest.
 *
 * Health is `down` unless the bucket reports Object Lock enabled and
 * versioning enabled (and, for `bucket-default`, a default retention rule):
 * a bucket that cannot hold WORM objects is not this destination.
 */

import { createHash } from 'node:crypto';
import {
  assertObject,
  digestHex,
  safeError,
  sha256Digest,
  type DestinationHealth,
  type Digest,
  type EvidenceDestination,
  type EvidenceObject,
  type HealthCheck,
  type ReadResult,
  type RetentionEvidence,
  type WriteReceipt,
} from './contracts.js';
import { retainUntil, validateRetention, type RetentionConfig } from './retention.js';
import { sha256Hex, signV4, type S3Credentials } from './sigv4.js';

export interface S3DestinationOptions {
  id: string;
  /** e.g. `https://s3.example.net` (no bucket in the host; path-style). */
  endpoint: string;
  region: string;
  bucket: string;
  /** Key prefix inside the bucket, e.g. `wasla/tools/`. */
  prefix?: string;
  credentials: S3Credentials;
  /** Required; there is no default (`retention.ts`). */
  retention: RetentionConfig;
  requestTimeoutMs?: number;
  now?: () => Date;
  /** Test seam; defaults to global fetch. */
  fetch?: typeof fetch;
}

interface S3Response {
  status: number;
  headers: Headers;
  body: Buffer;
}

function xmlValue(xml: string, tag: string): string | undefined {
  const match = new RegExp(`<${tag}>([^<]*)</${tag}>`).exec(xml);
  return match?.[1];
}

export class S3ObjectLockDestination implements EvidenceDestination {
  readonly kind = 's3-object-lock' as const;
  readonly id: string;
  private readonly endpoint: URL;
  private readonly region: string;
  private readonly bucket: string;
  private readonly prefix: string;
  private readonly credentials: S3Credentials;
  private readonly retention: RetentionConfig;
  private readonly timeoutMs: number;
  private readonly now: () => Date;
  private readonly fetchImpl: typeof fetch;

  constructor(options: S3DestinationOptions) {
    if (!options.id) throw new Error('s3 destination needs an id');
    this.endpoint = new URL(options.endpoint);
    if (this.endpoint.pathname !== '/' || this.endpoint.search) throw new Error('s3 endpoint must be a bare origin (path-style addressing)');
    if (!/^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/.test(options.bucket)) throw new Error('invalid bucket name');
    if (!options.credentials?.accessKeyId || !options.credentials?.secretAccessKey) throw new Error('s3 destination needs its own credentials');
    this.id = options.id;
    this.region = options.region;
    this.bucket = options.bucket;
    this.prefix = options.prefix ?? '';
    if (this.prefix && !/^[A-Za-z0-9._\-/]+\/$/.test(this.prefix)) throw new Error('prefix must be path-like and end with "/"');
    this.credentials = options.credentials;
    this.retention = validateRetention(options.retention);
    this.timeoutMs = options.requestTimeoutMs ?? 10_000;
    this.now = options.now ?? (() => new Date());
    this.fetchImpl = options.fetch ?? fetch;
  }

  credentialScope(): string {
    const keyId = createHash('sha256').update(this.credentials.accessKeyId).digest('hex').slice(0, 16);
    return `s3:${this.endpoint.origin}/${this.bucket}:key=${keyId}`;
  }

  private keyFor(digest: Digest): string {
    return `${this.prefix}sha256/${digestHex(digest)}`;
  }

  private async request(method: string, key: string | null, query: Record<string, string>, headers: Record<string, string> = {}, body?: Uint8Array): Promise<S3Response> {
    const url = new URL(`/${this.bucket}${key ? `/${key}` : ''}`, this.endpoint);
    for (const [k, v] of Object.entries(query)) url.searchParams.set(k, v);
    const payload = body ?? new Uint8Array();
    const signed = signV4({ method, url, headers, payloadSha256Hex: sha256Hex(payload), region: this.region, credentials: this.credentials, now: this.now() });
    const response = await this.fetchImpl(url, {
      method,
      headers: signed,
      ...(body ? { body: Buffer.from(body) } : {}),
      redirect: 'error',
      signal: AbortSignal.timeout(this.timeoutMs),
    });
    return { status: response.status, headers: response.headers, body: Buffer.from(await response.arrayBuffer()) };
  }

  private receipt(digest: Digest, status: WriteReceipt['status'], extra: Partial<WriteReceipt> = {}): WriteReceipt {
    return { destination: this.id, kind: this.kind, digest, status, key: this.keyFor(digest), at: this.now().toISOString(), ...extra };
  }

  private s3Error(op: string, res: S3Response): string {
    const text = res.body.toString('utf8');
    return `${op}: HTTP ${res.status}${xmlValue(text, 'Code') ? ` ${xmlValue(text, 'Code')}` : ''}`;
  }

  private async retentionOf(key: string, versionId: string): Promise<RetentionEvidence | null> {
    const res = await this.request('GET', key, { retention: '', versionId });
    if (res.status !== 200) return null;
    const xml = res.body.toString('utf8');
    const mode = xmlValue(xml, 'Mode');
    const until = xmlValue(xml, 'RetainUntilDate');
    if ((mode !== 'GOVERNANCE' && mode !== 'COMPLIANCE') || !until || Number.isNaN(Date.parse(until))) return null;
    return { mode, retainUntil: new Date(until).toISOString() };
  }

  /** Confirms an existing version: same bytes and under retention. */
  private async confirmExisting(object: EvidenceObject, key: string, res: S3Response): Promise<WriteReceipt> {
    const versionId = res.headers.get('x-amz-version-id') ?? undefined;
    if (sha256Digest(res.body) !== object.digest) {
      return this.receipt(object.digest, 'conflict', { ...(versionId ? { versionId } : {}), error: `object under ${key} hashes to ${sha256Digest(res.body)}; not overwritten` });
    }
    const retention = versionId ? await this.retentionOf(key, versionId) : null;
    if (!versionId || !retention) {
      return this.receipt(object.digest, 'conflict', { ...(versionId ? { versionId } : {}), error: `object under ${key} has the right bytes but no Object Lock retention` });
    }
    return this.receipt(object.digest, 'already-present', { versionId, retention });
  }

  async put(object: EvidenceObject): Promise<WriteReceipt> {
    assertObject(object);
    const key = this.keyFor(object.digest);
    try {
      const existing = await this.request('GET', key, {});
      if (existing.status === 200) return await this.confirmExisting(object, key, existing);
      if (existing.status !== 404) return this.receipt(object.digest, 'failed', { error: this.s3Error('GetObject', existing) });

      const headers: Record<string, string> = {
        'content-type': object.contentType,
        'content-md5': createHash('md5').update(object.bytes).digest('base64'),
        'if-none-match': '*',
        'x-amz-meta-wasla-sha256': digestHex(object.digest),
        'x-amz-meta-wasla-class': object.class,
      };
      let requestedUntil: string | null = null;
      if (this.retention.source === 'per-object') {
        requestedUntil = retainUntil(this.retention, this.now());
        headers['x-amz-object-lock-mode'] = this.retention.mode;
        headers['x-amz-object-lock-retain-until-date'] = requestedUntil;
      }
      const put = await this.request('PUT', key, {}, headers, object.bytes);
      if (put.status === 412 || put.status === 409) {
        // Someone wrote the key between our GET and PUT (or a retry of our own write landed).
        const again = await this.request('GET', key, {});
        if (again.status === 200) return await this.confirmExisting(object, key, again);
        return this.receipt(object.digest, 'failed', { error: `${this.s3Error('PutObject', put)}; then ${this.s3Error('GetObject', again)}` });
      }
      if (put.status !== 200) return this.receipt(object.digest, 'failed', { error: this.s3Error('PutObject', put) });
      const versionId = put.headers.get('x-amz-version-id');
      if (!versionId || versionId === 'null') return this.receipt(object.digest, 'failed', { error: 'PutObject returned no version id (bucket versioning off?)' });

      const retention = await this.retentionOf(key, versionId);
      if (!retention) return this.receipt(object.digest, 'failed', { versionId, error: 'written, but no Object Lock retention read back for this version' });
      if (requestedUntil && Date.parse(retention.retainUntil) + 1000 < Date.parse(requestedUntil)) {
        return this.receipt(object.digest, 'failed', { versionId, retention, error: `retention read back (${retention.retainUntil}) is shorter than requested (${requestedUntil})` });
      }
      if (this.retention.source === 'per-object' && retention.mode !== this.retention.mode) {
        return this.receipt(object.digest, 'failed', { versionId, retention, error: `retention mode read back is ${retention.mode}, configured ${this.retention.mode}` });
      }
      const back = await this.request('GET', key, { versionId });
      if (back.status !== 200 || sha256Digest(back.body) !== object.digest) {
        return this.receipt(object.digest, 'failed', { versionId, retention, error: back.status === 200 ? 'read-back hash mismatch' : this.s3Error('GetObject (read-back)', back) });
      }
      return this.receipt(object.digest, 'stored', { versionId, retention });
    } catch (error) {
      return this.receipt(object.digest, 'failed', { error: safeError(error) });
    }
  }

  async read(digest: Digest, options: { versionId?: string } = {}): Promise<ReadResult> {
    const base = { destination: this.id, kind: this.kind, digest } as const;
    const key = this.keyFor(digest);
    try {
      const res = await this.request('GET', key, options.versionId ? { versionId: options.versionId } : {});
      if (res.status === 200) {
        const actual = sha256Digest(res.body);
        if (actual !== digest) return { ...base, status: 'tampered', detail: `bytes hash to ${actual}` };
        return { ...base, status: 'intact', bytes: new Uint8Array(res.body) };
      }
      if (res.headers.get('x-amz-delete-marker') === 'true') {
        return { ...base, status: 'hidden', detail: `current version of ${key} is a delete marker; read with the recorded versionId` };
      }
      if (res.status === 404) return { ...base, status: 'missing', detail: this.s3Error('GetObject', res) };
      return { ...base, status: 'failed', detail: this.s3Error('GetObject', res) };
    } catch (error) {
      return { ...base, status: 'failed', detail: safeError(error) };
    }
  }

  async health(): Promise<DestinationHealth> {
    const checks: HealthCheck[] = [];
    const add = (name: string, ok: boolean, detail?: string) => checks.push({ name, ok, ...(detail ? { detail } : {}) });
    try {
      const lock = await this.request('GET', null, { 'object-lock': '' });
      const xml = lock.body.toString('utf8');
      add('bucket Object Lock enabled', lock.status === 200 && xmlValue(xml, 'ObjectLockEnabled') === 'Enabled', lock.status === 200 ? undefined : this.s3Error('GetObjectLockConfiguration', lock));
      if (this.retention.source === 'bucket-default') {
        const mode = xmlValue(xml, 'Mode');
        const period = xmlValue(xml, 'Days') ?? xmlValue(xml, 'Years');
        add('bucket default retention rule present (retention source: bucket-default)', lock.status === 200 && !!mode && !!period, mode && period ? `rule mode ${mode}` : 'no default rule');
      }
      const ver = await this.request('GET', null, { versioning: '' });
      add('bucket versioning enabled', ver.status === 200 && xmlValue(ver.body.toString('utf8'), 'Status') === 'Enabled', ver.status === 200 ? undefined : this.s3Error('GetBucketVersioning', ver));
    } catch (error) {
      add('endpoint reachable', false, safeError(error));
    }
    return {
      destination: this.id,
      kind: this.kind,
      status: checks.length > 0 && checks.every((c) => c.ok) ? 'healthy' : 'down',
      checkedAt: this.now().toISOString(),
      checks,
    };
  }
}
