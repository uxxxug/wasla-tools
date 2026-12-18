/**
 * F-6: the actor of a registry transition is the authenticated Core principal,
 * not a string from the request body. Before the fix, anyone holding the
 * control token could post `actor: "<any name in OPERATORS>"` and disable or
 * remove a tool as that operator.
 */
import { describe, expect, it } from 'vitest';
import { alice, bob, carol, start } from './control-harness.js';
import { manifest } from './fixtures.js';

async function withTool(operators: string[]) {
  const p = await start({ operators });
  expect((await p.call('/v1/tools', { body: manifest({ id: 'acme/new' }) })).status).toBe(201);
  const ev = (await p.call('/v1/evidence', { body: { kind: 'operator', phase: 'verified', subject: 'acme/new', artifactDigest: null, issuer: 'ops' } })).body;
  return { ...p, evidenceId: ev.id as string };
}

describe('registry transitions with Core configured', () => {
  it('refuses a body actor naming an operator without that operator\'s Core session', async () => {
    const p = await withTool([bob.principal.principal_id]);
    const forged = await p.call('/v1/tools/acme%2Fnew/transition', { body: { to: 'removed', evidenceId: p.evidenceId, actor: bob.principal.principal_id } });
    expect(forged.status).toBe(401);
    expect(forged.body.error).toBe('CORE_SESSION_REQUIRED');
    const impersonated = await p.call('/v1/tools/acme%2Fnew/transition', { as: alice, body: { to: 'removed', evidenceId: p.evidenceId, actor: bob.principal.principal_id } });
    expect(impersonated.status).toBe(403);
    expect(impersonated.body.error).toBe('ACTOR_MISMATCH');
    expect(p.plane.registry.get('acme/new').state).toBe('discovered');
    const refused = p.plane.audit.list({ limit: 100 }).filter((e) => e.action === 'tool.transition');
    expect(refused.every((e) => e.outcome === 'refused')).toBe(true);
    expect(refused.at(-1)!.actor).toMatchObject({ kind: 'core-principal', principalId: alice.principal.principal_id });
  });

  it('needs tools.approve and records the authenticated principal as the actor', async () => {
    const p = await withTool([bob.principal.principal_id, carol.principal.principal_id]);
    const noApprove = await p.call('/v1/tools/acme%2Fnew/transition', { as: carol, body: { to: 'removed', evidenceId: p.evidenceId } });
    expect(noApprove.status).toBe(403);
    expect(noApprove.body.error).toBe('CORE_PERMISSION_MISSING');
    const notOperator = await p.call('/v1/tools/acme%2Fnew/transition', { as: alice, body: { to: 'removed', evidenceId: p.evidenceId } });
    expect(notOperator.status).toBe(403);
    expect(notOperator.body.error).toBe('ACTOR_UNAUTHORIZED');
    expect(p.plane.registry.get('acme/new').state).toBe('discovered');
    const ok = await p.call('/v1/tools/acme%2Fnew/transition', { as: bob, body: { to: 'removed', evidenceId: p.evidenceId } });
    expect(ok.status).toBe(200);
    const record = p.plane.registry.get('acme/new');
    expect(record.state).toBe('removed');
    expect(record.history.at(-1)!.actor).toBe(bob.principal.principal_id);
    const accepted = p.plane.audit.list({ limit: 100 }).find((e) => e.action === 'tool.transition' && e.outcome === 'accepted')!;
    expect(accepted.actor).toMatchObject({ kind: 'core-principal', principalId: bob.principal.principal_id });
    expect(accepted.detail).toMatchObject({ operator: bob.principal.principal_id });
  });
});
