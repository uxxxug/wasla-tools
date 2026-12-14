/**
 * Core identity for execution records.
 *
 * Who started a run used to be "whoever held the plane's admin bearer": a
 * shared operator credential, not a person or a service Core knows. This
 * module binds each run to a principal that Core itself vouches for, through
 * the existing Core contract `GET /v1/sessions/current` (core-v1 OpenAPI,
 * schema `AuthenticatedPrincipal`). The caller presents its own Core session
 * credential; the Tool Plane never mints, stores or logs it.
 *
 * Fail closed, the same rule wasla-trust applies (src/http/auth.ts):
 *  - no / malformed / expired / revoked credential ⇒ `null` (the route answers 401);
 *  - Core unreachable, slow, or answering outside the contract ⇒ `IdentityUnavailable`
 *    (the route answers 503) — never "let it through";
 *  - no response caching: a session revoked in Core stops working on the next run.
 *
 * The principal is validated field by field against the published schema
 * (uuids, Role enum, Permission strings) before anything is recorded, so a
 * compromised or misconfigured Core URL cannot inject arbitrary text into the
 * evidence ledger.
 */

/** Core `Role` enum (core-v1 `components.schemas.Role`). */
export const CORE_ROLES = ['platform_admin', 'org_admin', 'org_member', 'support_agent', 'service'] as const;
export type CoreRole = (typeof CORE_ROLES)[number];

/** Core `AuthenticatedPrincipal` (core-v1). `service_name` is null for a human principal. */
export interface CorePrincipal {
  principal_id: string;
  identity_id: string;
  session_id: string;
  organization_ids: string[];
  roles: CoreRole[];
  permissions: string[];
  service_name: string | null;
}

/** What a run records about who started it. No credential material, only Core identifiers. */
export interface RunInitiator {
  source: 'core-session';
  principalId: string;
  identityId: string;
  sessionId: string;
  serviceName: string | null;
  roles: CoreRole[];
  organizationIds: string[];
  /** When Core confirmed the session for this run. */
  verifiedAt: string;
}

export class IdentityUnavailable extends Error {
  readonly code = 'IDENTITY_UNAVAILABLE';
  constructor(reason: string) {
    super(`core session verification unavailable: ${reason}`);
    this.name = 'IdentityUnavailable';
  }
}

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
/** Opaque Core credential: printable token characters only, bounded length. */
const CREDENTIAL = /^[A-Za-z0-9._~+/-]{16,2048}={0,2}$/;
/** Core permission names are dotted lower-case identifiers (`identity.read`, `session.issue`). */
const PERMISSION = /^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$/;
const SERVICE_NAME = /^[a-z0-9][a-z0-9._-]{0,127}$/;

/** Accepts `Bearer <token>` or the bare token; returns null when it is not a well-formed credential. */
export function sessionCredentialOf(value: string | string[] | undefined): string | null {
  if (typeof value !== 'string') return null;
  const token = value.startsWith('Bearer ') ? value.slice(7) : value;
  return CREDENTIAL.test(token) ? token : null;
}

/** Validates a Core answer against `AuthenticatedPrincipal`; returns null when it does not conform. */
export function parsePrincipal(body: unknown): CorePrincipal | null {
  if (typeof body !== 'object' || body === null || Array.isArray(body)) return null;
  const b = body as Record<string, unknown>;
  const uuid = (v: unknown): v is string => typeof v === 'string' && UUID.test(v);
  if (!uuid(b.principal_id) || !uuid(b.identity_id) || !uuid(b.session_id)) return null;
  if (!Array.isArray(b.organization_ids) || !b.organization_ids.every(uuid)) return null;
  if (!Array.isArray(b.roles) || !b.roles.every((r) => (CORE_ROLES as readonly unknown[]).includes(r))) return null;
  if (!Array.isArray(b.permissions) || !b.permissions.every((p) => typeof p === 'string' && PERMISSION.test(p))) return null;
  const service = b.service_name;
  if (service !== undefined && service !== null && (typeof service !== 'string' || !SERVICE_NAME.test(service))) return null;
  return {
    principal_id: b.principal_id.toLowerCase(),
    identity_id: b.identity_id.toLowerCase(),
    session_id: b.session_id.toLowerCase(),
    organization_ids: b.organization_ids.map((id) => id.toLowerCase()),
    roles: [...(b.roles as CoreRole[])],
    permissions: [...(b.permissions as string[])],
    service_name: typeof service === 'string' ? service : null,
  };
}

export type CoreIdentityVerifier = (credential: string, opts?: { correlationId?: string }) => Promise<CorePrincipal | null>;

export interface CoreIdentityOptions {
  /** Core origin, e.g. `https://core.internal`. A path is ignored. */
  baseUrl: string;
  fetch?: typeof fetch;
  /** Default 3000 ms; exceeding it is `IdentityUnavailable`. */
  timeoutMs?: number;
}

export function coreIdentityVerifier(options: CoreIdentityOptions): CoreIdentityVerifier {
  const base = new URL(options.baseUrl);
  if (base.protocol !== 'https:' && base.protocol !== 'http:') throw new Error('Core URL must be http(s)');
  const endpoint = new URL('/v1/sessions/current', base.origin).toString();
  const doFetch = options.fetch ?? fetch;
  const timeoutMs = options.timeoutMs ?? 3000;

  return async (credential, opts = {}) => {
    if (!CREDENTIAL.test(credential)) return null;
    let response: Response;
    try {
      response = await doFetch(endpoint, {
        method: 'GET',
        headers: {
          authorization: `Bearer ${credential}`,
          accept: 'application/json',
          ...(opts.correlationId ? { 'x-correlation-id': opts.correlationId } : {}),
        },
        redirect: 'error',
        signal: AbortSignal.timeout(timeoutMs),
      });
    } catch (error) {
      throw new IdentityUnavailable(error instanceof Error ? error.name : 'network');
    }
    if (response.status === 401 || response.status === 403) {
      await response.body?.cancel();
      return null;
    }
    if (response.status !== 200) {
      await response.body?.cancel();
      throw new IdentityUnavailable(`status ${response.status}`);
    }
    let body: unknown;
    try {
      body = await response.json();
    } catch {
      throw new IdentityUnavailable('unreadable body');
    }
    const principal = parsePrincipal(body);
    if (!principal) throw new IdentityUnavailable('principal does not match the core-v1 AuthenticatedPrincipal schema');
    return principal;
  };
}

export interface RunAuthorization {
  /**
   * Core permission a principal must hold to start a run. Core has no tool
   * permission yet (its Permission enum ends at `session.issue`); until it
   * publishes one this is left unset and any verified Core principal may run.
   * When set, a principal without it is refused (403).
   */
  requiredPermission?: string;
  /** When set, the principal must hold at least one of these roles. */
  allowedRoles?: CoreRole[];
}

/** Returns the refusal reason, or null when the principal may start a run. */
export function authorizationGap(principal: CorePrincipal, rules: RunAuthorization): string | null {
  if (rules.requiredPermission && !principal.permissions.includes(rules.requiredPermission)) {
    return `principal ${principal.principal_id} lacks the Core permission ${rules.requiredPermission}`;
  }
  if (rules.allowedRoles && rules.allowedRoles.length > 0 && !principal.roles.some((role) => rules.allowedRoles!.includes(role))) {
    return `principal ${principal.principal_id} holds none of the roles ${rules.allowedRoles.join(', ')}`;
  }
  return null;
}

export function initiatorOf(principal: CorePrincipal, verifiedAt: string): RunInitiator {
  return {
    source: 'core-session',
    principalId: principal.principal_id,
    identityId: principal.identity_id,
    sessionId: principal.session_id,
    serviceName: principal.service_name,
    roles: [...principal.roles],
    organizationIds: [...principal.organization_ids],
    verifiedAt,
  };
}

/**
 * Core tool permissions (Core ADR 0033). Kept outside the v1 `Permission`
 * enum, so they never appear in `principal.permissions`; the only way to learn
 * whether a principal holds one is to ask Core on its own session.
 */
export const TOOL_PERMISSIONS = ['tools.execute', 'tools.approve'] as const;
export type ToolPermission = (typeof TOOL_PERMISSIONS)[number];

/** Answers whether the session's principal holds `permission` (optionally in an organization). Throws `IdentityUnavailable`, never guesses. */
export type ToolAccessChecker = (
  credential: string,
  request: { permission: ToolPermission; organizationId?: string; correlationId?: string },
) => Promise<{ allowed: boolean; principalId: string } | null>;

/**
 * Client for Core `POST /v1/tools/access/check`. Fail closed:
 *  - 401/403 ⇒ `null` (the session is not valid; the route answers 401);
 *  - unreachable, slow, any other status, or a body outside the contract
 *    ⇒ `IdentityUnavailable` (503) — a Core that does not publish the
 *    operation yet (404) therefore refuses every run, it does not allow it;
 *  - `allowed` is true only when Core answered the literal `true` for the
 *    same permission it was asked about.
 */
export function coreToolAccessChecker(options: CoreIdentityOptions): ToolAccessChecker {
  const base = new URL(options.baseUrl);
  if (base.protocol !== 'https:' && base.protocol !== 'http:') throw new Error('Core URL must be http(s)');
  const endpoint = new URL('/v1/tools/access/check', base.origin).toString();
  const doFetch = options.fetch ?? fetch;
  const timeoutMs = options.timeoutMs ?? 3000;

  return async (credential, request) => {
    if (!CREDENTIAL.test(credential)) return null;
    if (!(TOOL_PERMISSIONS as readonly string[]).includes(request.permission)) throw new Error(`unknown tool permission ${String(request.permission)}`);
    if (request.organizationId !== undefined && !UUID.test(request.organizationId)) throw new Error('organizationId must be a uuid');
    let response: Response;
    try {
      response = await doFetch(endpoint, {
        method: 'POST',
        headers: {
          authorization: `Bearer ${credential}`,
          accept: 'application/json',
          'content-type': 'application/json',
          ...(request.correlationId ? { 'x-correlation-id': request.correlationId } : {}),
        },
        body: JSON.stringify({ permission: request.permission, ...(request.organizationId ? { organization_id: request.organizationId } : {}) }),
        redirect: 'error',
        signal: AbortSignal.timeout(timeoutMs),
      });
    } catch (error) {
      throw new IdentityUnavailable(error instanceof Error ? error.name : 'network');
    }
    if (response.status === 401 || response.status === 403) {
      await response.body?.cancel();
      return null;
    }
    if (response.status !== 200) {
      await response.body?.cancel();
      throw new IdentityUnavailable(`tools access check status ${response.status}`);
    }
    let body: unknown;
    try {
      body = await response.json();
    } catch {
      throw new IdentityUnavailable('unreadable tools access check body');
    }
    const b = (typeof body === 'object' && body !== null && !Array.isArray(body) ? body : {}) as Record<string, unknown>;
    if (typeof b.allowed !== 'boolean' || typeof b.principal_id !== 'string' || !UUID.test(b.principal_id) || b.permission !== request.permission) {
      throw new IdentityUnavailable('tools access check answer does not match the core-v1 contract');
    }
    return { allowed: b.allowed === true, principalId: b.principal_id.toLowerCase() };
  };
}
