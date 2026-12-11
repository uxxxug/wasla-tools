/**
 * Core identity binding (src/identity.ts + the run route in src/server.ts).
 *
 * A fake Core is a real HTTP server answering `GET /v1/sessions/current` with
 * the core-v1 `AuthenticatedPrincipal` shape, so the verifier is exercised
 * over the wire (headers, status codes, redirects, timeouts), not through a
 * stubbed function. The plane runs a real tool through a real runner and the
 * test reads the run record and the execution evidence back.
 */

import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { createServer, type IncomingMessage, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import type { ToolManifest } from '../src/contracts.js';
import {
  CORE_ROLES,
  IdentityUnavailable,
  authorizationGap,
  coreIdentityVerifier,
  parsePrincipal,
  sessionCredentialOf,
  type CorePrincipal,
} from '../src/identity.js';
import { createRunnerServer } from '../src/runner/http.js';
import { createLocalRunner, sha256File } from '../src/runner/local.js';
import { CORE_SESSION_HEADER, createToolPlane } from '../src/server.js';
import { manifest, passingScan } from './fixtures.js';

const ADMIN = 'identity-admin-token-0123456789';
const RUNNER = 'identity-runner-token-0123456789';
const GOOD = 'core-session-good-0123456789abcdef';
const SERVICE = 'core-session-service-0123456789abc';
const NO_PERMS = 'core-session-noperm-0123456789abcd';
const MALFORMED = 'core-session-malformed-0123456789a';
const BROKEN = 'core-session-broken-0123456789abcd';
const SLOW = 'core-session-slow-0123456789abcdef';
const REDIRECT = 'core-session-redirect-0123456789ab';

const principal: CorePrincipal = {
  principal_id: '11111111-1111-4111-8111-111111111111',
  identity_id: '22222222-2222-4222-8222-222222222222',
  session_id: '33333333-3333-4333-8333-333333333333',
  organization_ids: ['44444444-4444-4444-8444-444444444444'],
  roles: ['org_member'],
  permissions: ['identity.read', 'tools.execute'],
  service_name: null,
};

interface CoreCall {
  authorization: string | undefined;
  correlationId: string | undefined;
  path: string;
}
const coreCalls: CoreCall[] = [];
let core: Server;
let coreBase = '';

function startCore(): Promise<void> {
  core = createServer((req: IncomingMessage, res) => {
    coreCalls.push({
      authorization: req.headers.authorization,
      correlationId: req.headers['x-correlation-id'] as string | undefined,
      path: req.url ?? '',
    });
    const send = (status: number, body: unknown, headers: Record<string, string> = {}) => {
      res.writeHead(status, { 'content-type': 'application/json', ...headers });
      res.end(typeof body === 'string' ? body : JSON.stringify(body));
    };
    if (req.method !== 'GET' || req.url !== '/v1/sessions/current') return send(404, { code: 'not_found' });
    const token = req.headers.authorization?.replace(/^Bearer /, '');
    switch (token) {
      case GOOD:
        return send(200, principal);
      case SERVICE:
        return send(200, { ...principal, roles: ['service'], service_name: 'wasla-market', permissions: ['tools.execute'] });
      case NO_PERMS:
        return send(200, { ...principal, permissions: ['identity.read'] });
      case MALFORMED:
        return send(200, { ...principal, principal_id: 'not-a-uuid' });
      case BROKEN:
        return send(500, { code: 'internal', message: 'boom', retryable: true, correlation_id: 'x' });
      case SLOW:
        setTimeout(() => send(200, principal), 1500);
        return;
      case REDIRECT:
        return send(302, '', { location: 'http://127.0.0.1:1/' });
      default:
        return send(401, { code: 'unauthenticated', message: 'no', retryable: false, correlation_id: 'x' });
    }
  });
  return new Promise((resolve) =>
    core.listen(0, '127.0.0.1', () => {
      coreBase = `http://127.0.0.1:${(core.address() as AddressInfo).port}`;
      resolve();
    }),
  );
}

function close(server: Server): Promise<void> {
  return new Promise((resolve) => server.close(() => resolve()));
}

describe('principal parsing (core-v1 AuthenticatedPrincipal)', () => {
  it('accepts the contract shape and lower-cases ids', () => {
    const parsed = parsePrincipal({ ...principal, principal_id: principal.principal_id.toUpperCase() });
    expect(parsed?.principal_id).toBe(principal.principal_id);
    expect(parsed?.service_name).toBeNull();
  });

  it.each([
    ['non-object', 'x'],
    ['array', [principal]],
    ['bad principal_id', { ...principal, principal_id: 'x' }],
    ['missing session_id', { ...principal, session_id: undefined }],
    ['bad organization id', { ...principal, organization_ids: ['nope'] }],
    ['unknown role', { ...principal, roles: ['root'] }],
    ['non-dotted permission', { ...principal, permissions: ['everything'] }],
    ['injected permission text', { ...principal, permissions: ['tools.execute\nadmin'] }],
    ['bad service_name', { ...principal, service_name: 'Has Spaces' }],
  ])('rejects %s', (_name, body) => {
    expect(parsePrincipal(body)).toBeNull();
  });

  it('knows every Core role', () => {
    expect([...CORE_ROLES]).toEqual(['platform_admin', 'org_admin', 'org_member', 'support_agent', 'service']);
  });

  it('parses the session header strictly', () => {
    expect(sessionCredentialOf(`Bearer ${GOOD}`)).toBe(GOOD);
    expect(sessionCredentialOf(GOOD)).toBe(GOOD);
    expect(sessionCredentialOf('short')).toBeNull();
    expect(sessionCredentialOf(`Bearer ${GOOD} extra`)).toBeNull();
    expect(sessionCredentialOf([GOOD, GOOD])).toBeNull();
    expect(sessionCredentialOf(undefined)).toBeNull();
  });

  it('authorizes by configured permission and roles', () => {
    expect(authorizationGap(principal, {})).toBeNull();
    expect(authorizationGap(principal, { requiredPermission: 'tools.execute' })).toBeNull();
    expect(authorizationGap(principal, { requiredPermission: 'tools.admin' })).toMatch(/lacks the Core permission tools.admin/);
    expect(authorizationGap(principal, { allowedRoles: ['platform_admin'] })).toMatch(/holds none of the roles/);
  });
});

describe('Core session verifier over HTTP', () => {
  beforeAll(startCore);
  afterAll(() => close(core));

  it('resolves the principal and forwards the bearer and correlation id', async () => {
    const verify = coreIdentityVerifier({ baseUrl: `${coreBase}/ignored/path` });
    const before = coreCalls.length;
    await expect(verify(GOOD, { correlationId: 'trace-1' })).resolves.toEqual(principal);
    const call = coreCalls[before]!;
    expect(call.path).toBe('/v1/sessions/current');
    expect(call.authorization).toBe(`Bearer ${GOOD}`);
    expect(call.correlationId).toBe('trace-1');
  });

  it('returns null for a session Core refuses, without throwing', async () => {
    await expect(coreIdentityVerifier({ baseUrl: coreBase })('core-session-unknown-0123456789abc')).resolves.toBeNull();
  });

  it('does not call Core for a malformed credential', async () => {
    const before = coreCalls.length;
    await expect(coreIdentityVerifier({ baseUrl: coreBase })('bad token with spaces')).resolves.toBeNull();
    expect(coreCalls.length).toBe(before);
  });

  it.each([
    ['a 5xx', BROKEN, /status 500/],
    ['an answer outside the contract', MALFORMED, /AuthenticatedPrincipal/],
    ['a redirect', REDIRECT, /unavailable/],
  ])('fails closed on %s', async (_name, token, pattern) => {
    const verify = coreIdentityVerifier({ baseUrl: coreBase });
    await expect(verify(token)).rejects.toBeInstanceOf(IdentityUnavailable);
    await expect(verify(token)).rejects.toThrow(pattern);
  });

  it('fails closed on a timeout', async () => {
    await expect(coreIdentityVerifier({ baseUrl: coreBase, timeoutMs: 200 })(SLOW)).rejects.toBeInstanceOf(IdentityUnavailable);
  });

  it('fails closed when Core is unreachable', async () => {
    await expect(coreIdentityVerifier({ baseUrl: 'http://127.0.0.1:1' })(GOOD)).rejects.toBeInstanceOf(IdentityUnavailable);
  });
});

describe('runs are bound to a Core principal', () => {
  let dir = '';
  let runnerServer: Server;
  let planeServer: Server;
  let planeBase = '';
  let plane: ReturnType<typeof createToolPlane>;
  const ECHO = 'acme/echo-identity';

  beforeAll(async () => {
    await startCore();
    dir = mkdtempSync(join(tmpdir(), 'wasla-identity-'));
    const script = join(dir, 'echo.js');
    writeFileSync(
      script,
      "let s='';process.stdin.on('data',d=>s+=d).on('end',()=>{const i=JSON.parse(s);process.stdout.write(JSON.stringify({text:i.text,length:i.text.length}))})",
    );
    runnerServer = createRunnerServer({
      token: RUNNER,
      executor: createLocalRunner({ commands: { [ECHO]: { interpreter: process.execPath, artifactPath: script } } }),
    }).server;
    await new Promise<void>((resolve) => runnerServer.listen(0, '127.0.0.1', resolve));
    plane = createToolPlane({
      adminToken: ADMIN,
      runnerToken: RUNNER,
      runnerUrl: `http://127.0.0.1:${(runnerServer.address() as AddressInfo).port}`,
      operators: ['ops@example'],
      coreIdentity: coreIdentityVerifier({ baseUrl: coreBase, timeoutMs: 500 }),
      runAuthorization: { requiredPermission: 'tools.execute' },
    });
    planeServer = plane.server;
    await new Promise<void>((resolve) => planeServer.listen(0, '127.0.0.1', resolve));
    planeBase = `http://127.0.0.1:${(planeServer.address() as AddressInfo).port}`;

    const digest = sha256File(script);
    const item: ToolManifest = manifest({
      id: ECHO,
      name: 'echo-identity',
      source: { ...manifest().source, url: `https://example.com/${ECHO}.js`, ref: 'v1.0.0', digest },
    });
    plane.registry.register(item);
    const steps = [
      ['scanning', 'source-identified'],
      ['accepted', 'scan'],
      ['installed', 'install'],
      ['available', 'healthcheck'],
    ] as const;
    for (const [to, kind] of steps) {
      const evidence = plane.ledger.append({ kind, phase: 'verified', subject: ECHO, artifactDigest: digest, issuer: 'pipeline' });
      plane.registry.transition({ id: ECHO, to, evidenceId: evidence.id, actor: 'ops@example', ...(to === 'accepted' ? { scan: passingScan } : {}) });
    }
  });

  afterAll(async () => {
    await close(planeServer);
    await close(runnerServer);
    await close(core);
    rmSync(dir, { recursive: true, force: true });
  });

  async function newPlan(): Promise<string> {
    const response = await fetch(`${planeBase}/v1/plans`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: `Bearer ${ADMIN}` },
      body: JSON.stringify({ id: `task-${Math.random()}`, goal: 'echo', steps: [{ capability: 'text.extract', input: { text: 'hi' } }] }),
    });
    expect(response.status).toBe(201);
    return ((await response.json()) as { plan: { id: string } }).plan.id;
  }

  async function startRun(headers: Record<string, string>) {
    const planId = await newPlan();
    const response = await fetch(`${planeBase}/v1/plans/${planId}/runs`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: `Bearer ${ADMIN}`, ...headers },
    });
    return { status: response.status, correlation: response.headers.get('x-correlation-id'), body: (await response.json()) as Record<string, unknown> };
  }

  it('records the Core principal and correlation id in the run and its execution evidence', async () => {
    const before = plane.ledger.snapshot().length;
    const r = await startRun({ [CORE_SESSION_HEADER]: `Bearer ${GOOD}`, 'x-correlation-id': 'market:order-42' });
    expect(r.status).toBe(200);
    expect(r.correlation).toBe('market:order-42');
    const run = r.body.run as { status: string; correlationId: string; initiator: Record<string, unknown> };
    expect(run.status).toBe('verified');
    expect(run.correlationId).toBe('market:order-42');
    expect(run.initiator).toMatchObject({
      source: 'core-session',
      principalId: principal.principal_id,
      identityId: principal.identity_id,
      sessionId: principal.session_id,
      serviceName: null,
      roles: ['org_member'],
      organizationIds: principal.organization_ids,
    });
    const evidence = plane.ledger.snapshot().slice(before).find((record) => record.kind === 'execution');
    expect(evidence?.payload).toMatchObject({
      correlationId: 'market:order-42',
      initiator: { source: 'core-session', principalId: principal.principal_id, identityId: principal.identity_id, sessionId: principal.session_id, serviceName: null },
    });
    // No credential material reaches the ledger.
    expect(JSON.stringify(plane.ledger.snapshot())).not.toContain(GOOD);
    // Core saw the same trace id.
    expect(coreCalls.at(-1)?.correlationId).toBe('market:order-42');
  });

  it('records a service principal by its service name', async () => {
    const r = await startRun({ [CORE_SESSION_HEADER]: SERVICE });
    expect(r.status).toBe(200);
    expect((r.body.run as { initiator: { serviceName: string } }).initiator.serviceName).toBe('wasla-market');
  });

  it('generates a correlation id when the caller sends none', async () => {
    const r = await startRun({ [CORE_SESSION_HEADER]: GOOD });
    expect(r.status).toBe(200);
    expect(r.correlation).toMatch(/^[0-9a-f-]{36}$/);
    expect((r.body.run as { correlationId: string }).correlationId).toBe(r.correlation);
  });

  it.each([
    ['no Core session', {}, 401, 'CORE_SESSION_REQUIRED'],
    ['a session Core refuses', { [CORE_SESSION_HEADER]: 'core-session-unknown-0123456789abc' }, 401, 'CORE_SESSION_REJECTED'],
    ['a principal without the run permission', { [CORE_SESSION_HEADER]: NO_PERMS }, 403, 'CORE_PERMISSION_MISSING'],
    ['Core failing', { [CORE_SESSION_HEADER]: BROKEN }, 503, 'IDENTITY_UNAVAILABLE'],
    ['Core answering outside the contract', { [CORE_SESSION_HEADER]: MALFORMED }, 503, 'IDENTITY_UNAVAILABLE'],
    ['an invalid correlation id', { [CORE_SESSION_HEADER]: GOOD, 'x-correlation-id': 'has spaces/and slashes' }, 400, 'INVALID_CORRELATION_ID'],
  ])('refuses a run with %s and executes nothing', async (_name, headers, status, code) => {
    const runsBefore = plane.ledger.snapshot().filter((record) => record.kind === 'execution').length;
    const r = await startRun(headers as Record<string, string>);
    expect(r.status).toBe(status);
    expect(r.body.error).toBe(code);
    expect(plane.ledger.snapshot().filter((record) => record.kind === 'execution').length).toBe(runsBefore);
  });

  it('production refuses to start without a Core verifier', () => {
    expect(() => createToolPlane({ adminToken: ADMIN, production: true })).toThrow(/Core identity verifier/);
  });
});
