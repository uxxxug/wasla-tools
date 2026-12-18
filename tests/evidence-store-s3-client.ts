/**
 * Minimal raw S3 client for the evidence-store tests: bucket setup and the
 * operations the adapter itself never performs (DeleteObject, retention
 * changes), used to prove that the server refuses them.
 */
import { createHash } from 'node:crypto';
import { sha256Hex, signV4, type S3Credentials } from '../src/evidence-store/sigv4.js';

export interface RawResponse {
  status: number;
  headers: Headers;
  text: string;
}

export function rawS3(endpoint: string, credentials: S3Credentials, region = 'us-east-1') {
  return async function call(method: string, path: string, query: Record<string, string> = {}, headers: Record<string, string> = {}, body?: string | Uint8Array): Promise<RawResponse> {
    const url = new URL(path, endpoint);
    for (const [k, v] of Object.entries(query)) url.searchParams.set(k, v);
    const payload = typeof body === 'string' ? Buffer.from(body) : (body ?? new Uint8Array());
    const h = { ...headers };
    if (body !== undefined && !Object.keys(h).some((k) => k.toLowerCase() === 'content-md5')) {
      h['content-md5'] = createHash('md5').update(payload).digest('base64');
    }
    const signed = signV4({ method, url, headers: h, payloadSha256Hex: sha256Hex(payload), region, credentials, now: new Date() });
    const res = await fetch(url, { method, headers: signed, ...(body !== undefined ? { body: Buffer.from(payload) } : {}), signal: AbortSignal.timeout(10_000) });
    return { status: res.status, headers: res.headers, text: await res.text() };
  };
}

export const objectLockConfig = (mode: 'GOVERNANCE' | 'COMPLIANCE', days: number) =>
  `<ObjectLockConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>${mode}</Mode><Days>${days}</Days></DefaultRetention></Rule></ObjectLockConfiguration>`;
