/**
 * Client for Core `POST /v1/tools/access/check` (Core ADR 0033) against a
 * real socket that answers like Core does, including a Core that predates the
 * operation (404) — which must refuse, never allow.
 */
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { IdentityUnavailable, TOOL_PERMISSIONS, coreToolAccessChecker } from '../src/identity.js';

const PRINCIPAL = '11111111-1111-4111-8111-111111111111';
const ORG = '22222222-2222-4222-8222-222222222222';
const ADMIN = 'core-session-admin-0123456789';
const MEMBER = 'core-session-member-0123456789';
const OLD_CORE = 'core-session-oldcore-0123456789';
const WRONG_PERMISSION = 'core-session-wrongperm-0123456789';
const NOT_BOOLEAN = 'core-session-notbool-0123456789';
const SLOW = 'core-session-slow-0123456789abc';

const seen: Array<{ method: string; path: string; authorization: string; body: unknown; correlationId?: string }> = [];
let server: Server;
let base = '';

beforeAll(async () => {
  server = createServer(async (req, res) => {
    const chunks: Buffer[] = [];
    for await (const c of req) chunks.push(c as Buffer);
    const body = chunks.length ? JSON.parse(Buffer.concat(chunks).toString('utf8')) : undefined;
    const authorization = req.headers.authorization ?? '';
    seen.push({ method: req.method ?? '', path: req.url ?? '', authorization, body, ...(req.headers['x-correlation-id'] ? { correlationId: String(req.headers['x-correlation-id']) } : {}) });
    const send = (status: number, payload: unknown) => {
      res.writeHead(status, { 'content-type': 'application/json' });
      res.end(JSON.stringify(payload));
    };
    const token = authorization.replace(/^Bearer /, '');
    if (token === OLD_CORE) return send(404, { code: 'not_found' });
    if (token === SLOW) return setTimeout(() => send(200, { allowed: true, principal_id: PRINCIPAL, permission: body.permission }), 1000);
    if (req.method !== 'POST' || req.url !== '/v1/tools/access/check') return send(404, { code: 'not_found' });
    if (token === ADMIN) return send(200, { allowed: true, principal_id: PRINCIPAL, permission: body.permission });
    if (token === MEMBER) return send(200, { allowed: false, principal_id: PRINCIPAL, permission: body.permission });
    if (token === WRONG_PERMISSION) return send(200, { allowed: true, principal_id: PRINCIPAL, permission: 'tools.approve' });
    if (token === NOT_BOOLEAN) return send(200, { allowed: 'true', principal_id: PRINCIPAL, permission: body.permission });
    return send(401, { code: 'unauthenticated' });
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});
afterAll(() => new Promise<void>((resolve) => server.close(() => resolve())));

describe('Core tool-permission client', () => {
  it('publishes exactly the two tool permissions Core defines', () => {
    expect([...TOOL_PERMISSIONS]).toEqual(['tools.execute', 'tools.approve']);
  });

  it('asks Core with the caller session, permission, organization and trace id', async () => {
    const check = coreToolAccessChecker({ baseUrl: `${base}/ignored` });
    await expect(check(ADMIN, { permission: 'tools.execute', organizationId: ORG, correlationId: 'trace-7' })).resolves.toEqual({ allowed: true, principalId: PRINCIPAL });
    expect(seen.at(-1)).toEqual({ method: 'POST', path: '/v1/tools/access/check', authorization: `Bearer ${ADMIN}`, body: { permission: 'tools.execute', organization_id: ORG }, correlationId: 'trace-7' });
    await check(ADMIN, { permission: 'tools.approve' });
    expect(seen.at(-1)!.body).toEqual({ permission: 'tools.approve' });
  });

  it('passes a refusal through as allowed: false', async () => {
    await expect(coreToolAccessChecker({ baseUrl: base })(MEMBER, { permission: 'tools.approve' })).resolves.toEqual({ allowed: false, principalId: PRINCIPAL });
  });

  it('returns null for a session Core rejects', async () => {
    await expect(coreToolAccessChecker({ baseUrl: base })('core-session-unknown-0123456789', { permission: 'tools.execute' })).resolves.toBeNull();
  });

  it.each([
    ['a Core without the operation (404)', OLD_CORE, /status 404/],
    ['an answer about another permission', WRONG_PERMISSION, /contract/],
    ['a non-boolean allowed', NOT_BOOLEAN, /contract/],
  ])('fails closed on %s', async (_name, token, pattern) => {
    const check = coreToolAccessChecker({ baseUrl: base });
    await expect(check(token, { permission: 'tools.execute' })).rejects.toBeInstanceOf(IdentityUnavailable);
    await expect(check(token, { permission: 'tools.execute' })).rejects.toThrow(pattern);
  });

  it('fails closed on a timeout and on an unreachable Core', async () => {
    await expect(coreToolAccessChecker({ baseUrl: base, timeoutMs: 200 })(SLOW, { permission: 'tools.execute' })).rejects.toBeInstanceOf(IdentityUnavailable);
    await expect(coreToolAccessChecker({ baseUrl: 'http://127.0.0.1:1' })(ADMIN, { permission: 'tools.execute' })).rejects.toBeInstanceOf(IdentityUnavailable);
  });

  it('refuses unknown permissions and malformed organizations without calling Core', async () => {
    const before = seen.length;
    const check = coreToolAccessChecker({ baseUrl: base });
    await expect(check(ADMIN, { permission: 'tools.admin' as never })).rejects.toThrow(/unknown tool permission/);
    await expect(check(ADMIN, { permission: 'tools.execute', organizationId: 'acme' })).rejects.toThrow(/uuid/);
    await expect(check('bad token', { permission: 'tools.execute' })).resolves.toBeNull();
    expect(seen.length).toBe(before);
  });
});
