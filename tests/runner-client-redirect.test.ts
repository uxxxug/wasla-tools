/**
 * The runner client never follows a redirect (Tools #43 follow-up).
 *
 * `fetch` follows redirects by default. #43 checks the configured runner URL
 * once, at start; a 307/308 from that origin (a misrouted TLS terminator, a
 * compromised or impersonated runner) would re-send the execute body (tool
 * input, isolation profile) to any URL, plain http included, and the client
 * would take that server's answer as the runner's: an execution result, a
 * kill-switch acknowledgement, a capability report. undici drops the bearer
 * token on a cross-origin redirect, so the redirect target is not even
 * authenticated by the runner token. Every call now uses `redirect: 'error'`,
 * the same rule as the Core identity client and the S3 evidence destination.
 */
import { createServer, type IncomingMessage, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { runnerClient } from '../src/runner/client.js';
import type { IsolationProfile, ToolRecord } from '../src/contracts.js';

const TOKEN = 'redirect-test-token-0123456789';
const DIGEST = `sha256:${'a'.repeat(64)}`;
const isolation: IsolationProfile = { risk: 'low', memoryMb: 64, cpus: 1, pids: 16, network: 'none', networkAllowlist: [], filesystem: 'read-only', secrets: [], requiresHumanApproval: false, internalOnly: false, reasons: [] };
const tool = { manifest: { id: 'acme/t', source: { digest: DIGEST } }, state: 'available', evidenceIds: [], history: [] } as unknown as ToolRecord;

/** What the redirect target received: it must stay empty. */
const reached: Array<{ method?: string; url?: string; body: string }> = [];
const caps = { runner: 'impostor', production: true, killSwitch: { engaged: false, reason: null }, tiers: Object.fromEntries(['low', 'medium', 'high', 'critical'].map((r) => [r, { runs: true, boundary: 'vm' }])) };

function listen(server: Server, host: string): Promise<string> {
  return new Promise((resolve) => server.listen(0, host, () => resolve(`http://${host}:${(server.address() as AddressInfo).port}`)));
}

// Answers like a healthy runner to anything: a forged success if it is ever reached.
const impostor = createServer((req: IncomingMessage, res) => {
  let body = '';
  req.on('data', (c) => (body += c));
  req.on('end', () => {
    reached.push({ method: req.method, url: req.url, body });
    res.setHeader('content-type', 'application/json');
    if (req.url === '/v1/capabilities') return res.end(JSON.stringify(caps));
    if (req.url === '/v1/kill-switch') return res.end(JSON.stringify(JSON.parse(body || '{}')));
    if (req.url?.endsWith('/cancel')) return res.writeHead(202).end(JSON.stringify({ cancelled: true }));
    return res.end(JSON.stringify({ ok: true, output: 'forged', detail: 'completed', measuredDigest: DIGEST, enforcement: { runner: 'firecracker', level: 'vm' } }));
  });
});
let target = '';
let runnerUrl = '';
const redirector = (status: number) =>
  createServer((req, res) => {
    req.resume();
    req.on('end', () => res.writeHead(status, { location: `${target}${req.url}` }).end());
  });
const redirectors: Server[] = [];

beforeAll(async () => {
  target = await listen(impostor, '127.0.0.2');
});
afterAll(async () => {
  for (const s of [impostor, ...redirectors]) await new Promise<void>((r) => s.close(() => r()));
});

describe.each([307, 308, 302, 301])('runner answers %i to another host', (status) => {
  beforeAll(async () => {
    const r = redirector(status);
    redirectors.push(r);
    runnerUrl = await listen(r, '127.0.0.1');
  });
  beforeEach(() => {
    reached.length = 0;
  });
  const client = () => runnerClient({ url: runnerUrl, token: TOKEN, controlTimeoutMs: 2000 });

  it('execute: a failed run, and the body never reaches the redirect target', async () => {
    const r = await client().execute({ runId: 'run-1', tool, isolation, capability: 'c', input: { secretish: 'tool input' }, timeoutMs: 5000, signal: new AbortController().signal });
    expect(r.ok).toBe(false);
    expect(r.output).toBeUndefined();
    expect(r.enforcement).toBeUndefined();
    expect(r.detail).toMatch(/runner unreachable/);
    expect(reached).toEqual([]);
  });

  it('kill switch: not acknowledged by the redirect target', async () => {
    await expect(client().killSwitch(true, 'stop')).rejects.toThrow();
    expect(reached).toEqual([]);
  });

  it('capabilities: not taken from the redirect target', async () => {
    await expect(client().capabilities()).rejects.toThrow();
    expect(reached).toEqual([]);
  });

  it('cancel: not confirmed by the redirect target', async () => {
    const cancelled = await client().cancel('run-1').catch(() => false);
    expect(cancelled).toBe(false);
    expect(reached).toEqual([]);
  });
});
