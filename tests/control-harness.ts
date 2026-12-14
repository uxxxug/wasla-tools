/**
 * Shared harness for the control-plane HTTP tests that came with the
 * approval-digest and write-ahead-audit work (approval-binding.test.ts,
 * audit-durability.test.ts). Same fakes as control-plane.test.ts: Core at the
 * function boundary, a scriptable executor, a real HTTP socket.
 */
import { afterEach } from 'vitest';
import type { AddressInfo } from 'node:net';
import { createToolPlane, CORE_SESSION_HEADER, type ServerOptions } from '../src/server.js';
import { IdentityUnavailable, type CorePrincipal, type ToolAccessChecker, type ToolPermission } from '../src/identity.js';
import type { Executor, RunnerCapabilities } from '../src/orchestrator.js';
import type { ToolManifest } from '../src/contracts.js';
import type { EvidenceLedger } from '../src/evidence.js';
import type { ToolRegistry } from '../src/registry.js';
import { manifest, passingScan } from './fixtures.js';

export const ADMIN = 'control-admin-token-0123456789';

const uuid = (n: number, k = 0) => `${String(n).padStart(8, '0')}-${String(k).padStart(4, '0')}-4000-8000-000000000000`;

export interface Person {
  token: string;
  principal: CorePrincipal;
  grants: ToolPermission[];
}

export function person(n: number, grants: ToolPermission[]): Person {
  return {
    token: `core-session-person-${n}-0123456789`,
    principal: { principal_id: uuid(n, 1), identity_id: uuid(n, 2), session_id: uuid(n, 3), organization_ids: [], roles: ['platform_admin'], permissions: [], service_name: null },
    grants,
  };
}

export const alice = person(1, ['tools.execute', 'tools.approve']); // requester
export const bob = person(2, ['tools.execute', 'tools.approve']); // approver
export const carol = person(3, ['tools.execute']); // may run, may not approve
export const dave = person(4, []); // valid session, no tool permission
const people = [alice, bob, carol, dave];

export const core = { down: false };
const coreIdentity: ServerOptions['coreIdentity'] = async (credential) => {
  if (core.down) throw new IdentityUnavailable('status 502');
  return people.find((p) => p.token === credential)?.principal ?? null;
};
const toolChecks: Array<{ permission: ToolPermission; organizationId?: string }> = [];
const toolAccess: ToolAccessChecker = async (credential, request) => {
  if (core.down) throw new IdentityUnavailable('status 502');
  toolChecks.push({ permission: request.permission, ...(request.organizationId ? { organizationId: request.organizationId } : {}) });
  const p = people.find((x) => x.token === credential);
  return p ? { allowed: p.grants.includes(request.permission), principalId: p.principal.principal_id } : null;
};

type Behaviour = 'ok' | 'hang' | 'slow';
export function fakeRunner() {
  const calls: string[] = [];
  const inputs: unknown[] = [];
  let onExecute: ((toolId: string, input: unknown) => Promise<void> | void) | undefined;
  const kills: Array<{ engaged: boolean; reason: string }> = [];
  const cancels: string[] = [];
  let behaviour: Behaviour = 'ok';
  let killFails = false;
  const caps: Omit<RunnerCapabilities, 'killSwitch'> = {
    runner: 'fake',
    production: false,
    tiers: {
      low: { runs: true, boundary: 'namespace-sandbox' },
      medium: { runs: true, boundary: 'namespace-sandbox' },
      high: { runs: true, boundary: 'namespace-sandbox' },
      critical: { runs: false, boundary: null, reason: 'critical-risk tools require a VM runner and none is configured' },
    },
  };
  const executor: Executor = {
    async execute({ tool, signal, input }) {
      calls.push(tool.manifest.id);
      inputs.push(input);
      if (onExecute) await onExecute(tool.manifest.id, input);
      if (behaviour === 'hang') await new Promise(() => {}); // ignores the signal entirely
      if (behaviour === 'slow') {
        await new Promise<void>((resolve) => {
          const t = setTimeout(resolve, 5_000);
          signal.addEventListener('abort', () => {
            clearTimeout(t);
            resolve();
          });
        });
        if (signal.aborted) return { ok: false, detail: 'aborted', measuredDigest: '', durationMs: 1 };
      }
      return { ok: true, output: { text: 'hello', length: 5 }, detail: '', measuredDigest: tool.manifest.source.digest, durationMs: 1 };
    },
    async cancel(runId) {
      cancels.push(runId);
      return true;
    },
    async killSwitch(engaged, reason) {
      if (killFails) throw new Error('runner unreachable');
      kills.push({ engaged, reason });
    },
    async capabilities() {
      return caps;
    },
  };
  return {
    executor,
    calls,
    inputs,
    set onExecute(fn: ((toolId: string, input: unknown) => Promise<void> | void) | undefined) {
      onExecute = fn;
    },
    kills,
    cancels,
    caps,
    set behaviour(b: Behaviour) {
      behaviour = b;
    },
    set killFails(v: boolean) {
      killFails = v;
    },
  };
}

export function promote(registry: ToolRegistry, ledger: EvidenceLedger, item: ToolManifest, scan = passingScan): void {
  registry.register(item);
  const subject = item.id;
  const ev = (kind: 'source-identified' | 'scan' | 'install' | 'healthcheck', issuer: string) =>
    ledger.append({ kind, phase: 'verified', subject, artifactDigest: item.source.digest, issuer });
  registry.transition({ id: subject, to: 'scanning', evidenceId: ev('source-identified', 'adapter').id, actor: 'test' });
  registry.transition({ id: subject, to: 'accepted', evidenceId: ev('scan', 'scanner').id, actor: 'test', scan });
  registry.transition({ id: subject, to: 'installed', evidenceId: ev('install', 'runner').id, actor: 'test' });
  registry.transition({ id: subject, to: 'available', evidenceId: ev('healthcheck', 'runner').id, actor: 'test' });
}

/** A secret makes the tool high risk (policy.ts), so it requires human approval. */
export const highRisk = (id = 'acme/extractor') => manifest({ id, secrets: [{ name: 'API_TOKEN', required: true, scope: 'acme' }] });

export const servers: Array<() => Promise<void>> = [];
afterEach(async () => {
  core.down = false;
  toolChecks.length = 0;
  while (servers.length) await servers.pop()!();
});

export async function start(extra: Partial<ServerOptions> = {}, runner = fakeRunner()) {
  const plane = createToolPlane({ adminToken: ADMIN, coreIdentity, toolAccess, executor: runner.executor, ...extra });
  await new Promise<void>((resolve) => plane.server.listen(0, '127.0.0.1', resolve));
  const base = `http://127.0.0.1:${(plane.server.address() as AddressInfo).port}`;
  servers.push(async () => {
    await new Promise<void>((resolve) => {
      plane.server.close(() => resolve());
      plane.server.closeAllConnections();
    });
  });
  async function call(path: string, init: { method?: string; body?: unknown; as?: Person | null; token?: string } = {}) {
    const response = await fetch(`${base}${path}`, {
      method: init.method ?? (init.body === undefined ? 'GET' : 'POST'),
      headers: {
        'content-type': 'application/json',
        authorization: `Bearer ${init.token ?? ADMIN}`,
        ...(init.as ? { [CORE_SESSION_HEADER]: init.as.token } : {}),
      },
      ...(init.body === undefined ? {} : { body: JSON.stringify(init.body) }),
    });
    return { status: response.status, body: (await response.json()) as Record<string, any> };
  }
  const planFor = async () => (await call('/v1/plans', { body: { id: 't', goal: 'extract', steps: [{ capability: 'text.extract', input: { text: 'hello' } }] } })).body.plan.id as string;
  return { plane, call, runner, planFor };
}

export async function waitFor(check: () => Promise<boolean> | boolean, ms = 3000): Promise<void> {
  const until = Date.now() + ms;
  while (!(await check())) {
    if (Date.now() > until) throw new Error('condition not reached');
    await new Promise((r) => setTimeout(r, 10));
  }
}
