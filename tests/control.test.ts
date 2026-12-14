import { describe, expect, it } from 'vitest';
import { ApprovalStore, ControlError, KillSwitch, MAX_APPROVAL_TTL_MS, type ApprovalBinding } from '../src/control.js';
import type { RunInitiator } from '../src/identity.js';

function who(n: number): RunInitiator {
  const id = `${String(n).padStart(8, '0')}-0000-4000-8000-000000000000`;
  return { source: 'core-session', principalId: id, identityId: id.replace('4000', '4111'), sessionId: id.replace('8000', '8222'), serviceName: null, roles: ['platform_admin'], organizationIds: [], verifiedAt: '2026-12-13T00:00:00.000Z' };
}

const D = `sha256:${'d'.repeat(64)}`;
const LATER = '2100-01-01T00:00:00.000Z';

const binding: ApprovalBinding = { stepIndex: 0, toolId: 'acme/x', artifactDigest: `sha256:${'a'.repeat(64)}`, risk: 'high' };

function clock(start = Date.parse('2026-12-13T00:00:00Z')) {
  let t = start;
  return { now: () => new Date(t), advance: (ms: number) => (t += ms) };
}

function check(store: ApprovalStore, overrides: Partial<Parameters<ApprovalStore['check']>[0]> = {}) {
  return store.check({ planId: 'plan-1', runId: 'run-1', stepIndex: 0, toolId: 'acme/x', artifactDigest: binding.artifactDigest, risk: 'high', inputsDigest: D, runStartedAt: LATER, initiator: who(1), ...overrides });
}

describe('kill switch', () => {
  it('latches, records who and why, and bumps a generation on every change', () => {
    let changes = 0;
    const ks = new KillSwitch(undefined, () => (changes += 1));
    expect(ks.engaged).toBe(false);
    expect(ks.engage({ kind: 'admin-token' }, 'incident').changed).toBe(true);
    expect(ks.engage({ kind: 'admin-token' }, 'second').changed).toBe(false);
    expect(ks.state()).toMatchObject({ engaged: true, generation: 1, reason: 'incident' });
    expect(ks.release({ kind: 'core-principal', principalId: 'p' }, 'resolved').state).toMatchObject({ engaged: false, generation: 2 });
    expect(changes).toBe(2);
  });

  it('restores a persisted engaged state', () => {
    const ks = new KillSwitch({ engaged: true, generation: 7, changedAt: 'x', by: { kind: 'admin-token' }, reason: 'held' });
    expect(ks.engaged).toBe(true);
    expect(ks.state().generation).toBe(7);
  });
});

describe('approval store', () => {
  it('refuses a plan with nothing to approve and an out-of-range lifetime', () => {
    const store = new ApprovalStore();
    expect(() => store.request({ planId: 'p', inputsDigest: D, bindings: [], requester: who(1) })).toThrow(/requires approval/);
    expect(() => store.request({ planId: 'p', inputsDigest: D, bindings: [binding], requester: who(1), ttlMs: MAX_APPROVAL_TTL_MS + 1 })).toThrow(/ttlMs/);
    expect(() => store.request({ planId: 'p', inputsDigest: D, bindings: [binding], requester: who(1), ttlMs: 10 })).toThrow(/ttlMs/);
  });

  it('forbids self-approval by principal and by identity', () => {
    const store = new ApprovalStore();
    const a = store.request({ planId: 'plan-1', inputsDigest: D, bindings: [binding], requester: who(1) });
    expect(() => store.decide(a.id, { approver: who(1), decision: 'grant', reason: 'looks fine' })).toThrow(/cannot decide/);
    const sameIdentity = { ...who(2), identityId: who(1).identityId };
    try {
      store.decide(a.id, { approver: sameIdentity, decision: 'grant', reason: 'looks fine' });
      throw new Error('expected refusal');
    } catch (error) {
      expect(error).toBeInstanceOf(ControlError);
      expect((error as ControlError).code).toBe('SELF_APPROVAL_FORBIDDEN');
    }
    expect(store.get(a.id).status).toBe('pending');
  });

  it('requires a reason and decides only once', () => {
    const store = new ApprovalStore();
    const a = store.request({ planId: 'plan-1', inputsDigest: D, bindings: [binding], requester: who(1) });
    expect(() => store.decide(a.id, { approver: who(2), decision: 'grant', reason: ' ' })).toThrow(/reason/);
    expect(store.decide(a.id, { approver: who(2), decision: 'deny', reason: 'not this week' }).status).toBe('denied');
    expect(() => store.decide(a.id, { approver: who(3), decision: 'grant', reason: 'overrule' })).toThrow(/already denied/);
    expect(check(store).granted).toBe(false);
  });

  it('expires: a pending approval cannot be granted, a granted one cannot be used', () => {
    const c = clock();
    const store = new ApprovalStore([], () => {}, c.now);
    const a = store.request({ planId: 'plan-1', inputsDigest: D, bindings: [binding], requester: who(1), ttlMs: 60_000 });
    c.advance(60_001);
    expect(() => store.decide(a.id, { approver: who(2), decision: 'grant', reason: 'late' })).toThrow(/expired/);
    const b = store.request({ planId: 'plan-1', inputsDigest: D, bindings: [binding], requester: who(1), ttlMs: 60_000 });
    store.decide(b.id, { approver: who(2), decision: 'grant', reason: 'reviewed' });
    c.advance(60_001);
    expect(check(store)).toMatchObject({ granted: false });
    expect(store.get(b.id).status).toBe('expired');
  });

  it('is single-use: consumed by the first run, which alone may use it for later steps', () => {
    const store = new ApprovalStore();
    const a = store.request({ planId: 'plan-1', inputsDigest: D, bindings: [binding, { ...binding, stepIndex: 1 }], requester: who(1) });
    store.decide(a.id, { approver: who(2), decision: 'grant', reason: 'reviewed' });
    expect(check(store)).toMatchObject({ granted: true, consumed: true, approvalId: a.id });
    expect(check(store, { stepIndex: 1 })).toMatchObject({ granted: true, consumed: false });
    expect(check(store, { runId: 'run-2' })).toMatchObject({ granted: false });
    expect(store.get(a.id)).toMatchObject({ status: 'consumed', consumedByRun: 'run-1' });
  });

  it('covers only the requester, the exact tool bytes and the risk it was granted for', () => {
    const store = new ApprovalStore();
    const a = store.request({ planId: 'plan-1', inputsDigest: D, bindings: [binding], requester: who(1) });
    store.decide(a.id, { approver: who(2), decision: 'grant', reason: 'reviewed' });
    expect(check(store, { initiator: who(3) }).detail).toMatch(/another principal/);
    expect(check(store, { initiator: undefined }).detail).toMatch(/no Core principal/);
    expect(check(store, { artifactDigest: `sha256:${'b'.repeat(64)}` }).detail).toMatch(/digest/);
    expect(check(store, { risk: 'critical' }).detail).toMatch(/now critical/);
    expect(check(store, { toolId: 'acme/fallback' }).detail).toMatch(/does not cover/);
    expect(check(store, { planId: 'plan-2' }).granted).toBe(false);
    // None of the refusals consumed it.
    expect(store.get(a.id).status).toBe('granted');
  });

  it('survives a snapshot round trip and refuses malformed persisted records', () => {
    const store = new ApprovalStore();
    const a = store.request({ planId: 'plan-1', inputsDigest: D, bindings: [binding], requester: who(1) });
    const restored = new ApprovalStore(store.snapshot());
    expect(restored.get(a.id).status).toBe('pending');
    expect(() => new ApprovalStore([{ id: 'x' }])).toThrow(/malformed/);
  });
});
