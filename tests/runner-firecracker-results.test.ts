/**
 * Host-side judgement of what comes back from a guest, without KVM.
 *
 * A stand-in VMM (a small Node program pinned by digest exactly like the real
 * binary) receives the real `--config-file` the backend writes, reads the real
 * job drive and writes a chosen result to the real output drive — or crashes.
 * This drives the backend's complete post-run path (result parsing, run and
 * instance binding, tool-limit attestation, OOM reporting, teardown) with
 * results a real guest would never produce: stale, replayed, unbound, forged,
 * unconfined. The same checks run on every real microVM in
 * `runner-firecracker.kvm.test.ts`.
 */
import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmdirSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, describe, expect, it } from 'vitest';
import type { IsolationProfile } from '../src/contracts.js';
import type { GuestImage } from '../src/runner/vm/contracts.js';
import { probeCgroupParent } from '../src/runner/cgroup.js';
import { seccompProfile } from '../src/runner/seccomp.js';
import { VM_GUEST_RESERVE_MB, firecrackerBackend } from '../src/runner/vm/firecracker.js';

const digestOf = (bytes: Buffer | string): string => `sha256:${createHash('sha256').update(bytes).digest('hex')}`;

type Mode = 'ok' | 'stale-run' | 'replay' | 'no-limits' | 'wider-limits' | 'oom' | 'crash' | 'no-result' | 'nic' | 'escape' | 'stuck-cgroup' | 'no-seccomp' | 'other-seccomp' | 'unfiltered';

/** Argument of the process the `escape` stand-in leaves behind, so the test can look for it. */
const ESCAPE_MARK = `${4000 + Math.floor(Math.random() * 5000)}.${process.pid}`;

/** A VMM stand-in: reads the job the backend wrote and answers per `mode`. */
function fakeVmm(mode: Mode, stash: string): string {
  return `#!${process.execPath}
const fs = require('node:fs');
const argv = process.argv.slice(2);
const config = JSON.parse(fs.readFileSync(argv[argv.indexOf('--config-file') + 1], 'utf8'));
const drive = (id) => config.drives.find((d) => d.drive_id === id).path_on_host;
const jb = fs.readFileSync(drive('job'));
const job = JSON.parse(jb.subarray(16, 16 + Number(jb.readBigUInt64BE(8))).toString('utf8'));
const mode = ${JSON.stringify(mode)};
const stash = ${JSON.stringify(stash)};
if (mode === 'crash') process.kill(process.pid, 'SIGSEGV');
if (mode === 'no-result') process.exit(0);
// A process that leaves the VMM's process group and session and outlives the VMM.
if (mode === 'escape') {
  const escapee = require('node:child_process').spawn('/bin/sleep', [${JSON.stringify(ESCAPE_MARK)}], { detached: true, stdio: 'ignore' });
  escapee.unref();
  fs.writeFileSync(stash + '.escapee', String(escapee.pid));
}
// Something the host cannot tear down: a child cgroup inside the run's leaf makes rmdir fail (EBUSY).
if (mode === 'stuck-cgroup') {
  const rel = fs.readFileSync('/proc/self/cgroup', 'utf8').split('\\n').find((l) => l.startsWith('0::')).slice(3).trim();
  fs.mkdirSync('/sys/fs/cgroup' + rel + '/stuck');
}
const mib = 1024 * 1024;
const result = {
  v: 1, status: 'exited', runId: mode === 'stale-run' ? 'some-earlier-run' : job.runId, instanceId: job.instanceId,
  artifactDigest: job.artifact.digest, artifactDigestAfter: job.artifact.digest,
  guest: { kernelRelease: '6.1.0-guest', kernelVersion: 'Linux', bootId: 'guest-boot', cmdline: '', cpus: 1, memTotalKb: 200000,
    interfaces: mode === 'nic' ? ['eth0', 'lo'] : ['lo'], rootReadOnly: true, pid: 1 },
  exitCode: mode === 'oom' ? null : 0, signal: mode === 'oom' ? 9 : null,
  stdoutB64: Buffer.from('{"done":true}').toString('base64'), stdoutBytes: 13, stderrTail: '', toolUid: 65534, durationMs: 5,
  limits: { memoryMaxBytes: job.toolMemoryMb * mib * (mode === 'wider-limits' ? 2 : 1), memoryPeakBytes: job.toolMemoryMb * mib,
    oomEvents: mode === 'oom' ? 1 : 0, oomKills: mode === 'oom' ? 1 : 0, pidsMax: job.pids, pidsLimitHits: 0 },
};
if (mode === 'no-limits') delete result.limits;
// T-15: the agent echoes the filter the host sent and what it observed on the tool process.
result.toolSeccomp = { name: job.toolSeccomp.name, digest: mode === 'other-seccomp' ? 'sha256:' + '0'.repeat(64) : job.toolSeccomp.digest,
  mode: mode === 'unfiltered' ? 0 : 2, filters: mode === 'unfiltered' ? 0 : 1, noNewPrivs: mode === 'unfiltered' ? 0 : 1 };
if (mode === 'no-seccomp') delete result.toolSeccomp;
const payload = Buffer.from(JSON.stringify(result));
const head = Buffer.alloc(16); Buffer.from('WASLAR01').copy(head); head.writeBigUInt64BE(BigInt(payload.length), 8);
let frame = Buffer.concat([head, payload]);
if (mode === 'ok') fs.writeFileSync(stash, frame);
if (mode === 'replay') frame = fs.readFileSync(stash); // a genuine result of an earlier run, byte for byte
const fd = fs.openSync(drive('out'), 'r+'); fs.writeSync(fd, frame, 0, frame.length, 0); fs.closeSync(fd);
`;
}

function profile(overrides: Partial<IsolationProfile> = {}): IsolationProfile {
  return {
    risk: 'critical', memoryMb: 256, cpus: 1, pids: 64, network: 'none', networkAllowlist: [], filesystem: 'read-only',
    secrets: [], requiresHumanApproval: false, internalOnly: false, reasons: [], ...overrides,
  };
}

function setup(mode: Mode, stash: string, cgroupParent?: string) {
  const dir = mkdtempSync(join(tmpdir(), 'wasla-fc-results-'));
  const assets = { firecracker: join(dir, 'firecracker'), seccompFilter: join(dir, 'seccomp.bpf'), kernel: join(dir, 'vmlinux'), rootfs: join(dir, 'rootfs.squashfs') };
  writeFileSync(assets.firecracker, fakeVmm(mode, stash));
  chmodSync(assets.firecracker, 0o755);
  for (const f of ['seccompFilter', 'kernel', 'rootfs'] as const) writeFileSync(assets[f], `fake ${f}\n`);
  const image: GuestImage = {
    backend: 'firecracker', imageRef: 'wasla-guest/test@1',
    kernelDigest: digestOf(readFileSync(assets.kernel)), rootfsDigest: digestOf(readFileSync(assets.rootfs)),
    vmmDigest: digestOf(readFileSync(assets.firecracker)), vmmSeccompDigest: digestOf(readFileSync(assets.seccompFilter)),
  };
  const artifact = join(dir, 'tool.py');
  writeFileSync(artifact, 'print("{}")\n');
  const workRoot = join(dir, 'work');
  const backend = firecrackerBackend({
    image, assets, devicePresent: () => true, interpreters: ['/usr/bin/python3'], workRoot, vmmJail: false,
    ...(cgroupParent ? { cgroupParent } : {}),
    commands: { 'acme/tool': { artifactPath: artifact, interpreter: '/usr/bin/python3' } },
  });
  const run = (runId = `run-${mode}`) => backend.execute({
    runId, toolId: 'acme/tool', capability: 'c', input: {}, isolation: profile(), expectedDigest: digestOf(readFileSync(artifact)),
    timeoutMs: 10_000, image, signal: new AbortController().signal,
  });
  return { run, backend, workRoot };
}

const teardown = (r: { facts?: Record<string, unknown> }) => (r.facts as { vm: { teardown: unknown } }).vm.teardown;

describe('host judgement of guest results (stand-in VMM, no KVM)', () => {
  const stash = join(mkdtempSync(join(tmpdir(), 'wasla-stash-')), 'earlier-result.bin');

  it('control: a well-formed, bound, confined result is accepted and carries the tool limits', async () => {
    const { run, backend } = setup('ok', stash);
    const r = await run('run-earlier');
    expect(r.detail).toBe('completed in a fresh microVM; instance destroyed');
    expect(r.ok).toBe(true);
    expect(r.output).toEqual({ done: true });
    expect((r.facts as { vm: { toolLimits: unknown } }).vm.toolLimits).toMatchObject({ memoryMaxBytes: (256 - VM_GUEST_RESERVE_MB) * 1024 * 1024, pidsMax: 64, oomKills: 0 });
    expect(teardown(r)).toEqual({ processGone: true, cgroupRemoved: true, workDirRemoved: true });
    expect(backend.active()).toEqual([]);
    expect(existsSync(stash)).toBe(true);
  });

  it('rejects a replayed result: the genuine output of an earlier run, byte for byte', async () => {
    const r = await setup('replay', stash).run('run-later');
    expect(r.ok).toBe(false);
    expect(r.attestation).toBeUndefined();
    expect(r.detail).toBe('guest result is not bound to this run and instance');
  });

  it('rejects a result bound to another run', async () => {
    const r = await setup('stale-run', stash).run();
    expect(r.ok).toBe(false);
    expect(r.detail).toBe('guest result is not bound to this run and instance');
  });

  it('rejects a result that does not prove the tool was confined, or was confined more loosely than requested', async () => {
    const none = await setup('no-limits', stash).run();
    expect(none.ok).toBe(false);
    expect(none.detail).toBe('guest reported no tool cgroup limits; the tool was not confined');
    const wider = await setup('wider-limits', stash).run();
    expect(wider.ok).toBe(false);
    expect(wider.detail).toMatch(/^guest tool limits differ from the request \(memory\.max \d+, want 167772160; pids\.max 64, want 64\)$/);
  });

  it('rejects a result that does not prove the tool ran under the requested seccomp filter (T-15)', async () => {
    const none = await setup('no-seccomp', stash).run();
    expect(none.ok).toBe(false);
    expect(none.attestation).toBeUndefined();
    expect(none.detail).toBe('guest reported no tool seccomp filter; the tool was not filtered');
    const other = await setup('other-seccomp', stash).run();
    expect(other.ok).toBe(false);
    expect(other.detail).toMatch(/^guest tool seccomp filter sha256:0{64} is not the requested sha256:[0-9a-f]{64}$/);
    const unfiltered = await setup('unfiltered', stash).run();
    expect(unfiltered.ok).toBe(false);
    expect(unfiltered.detail).toBe('tool process was not observed under a seccomp filter (Seccomp 0, NoNewPrivs 0, filters 0)');
  });

  it('sends the bwrap sandbox profile to the guest and records what the guest observed', async () => {
    const r = await setup('ok', stash).run('run-seccomp-facts');
    expect(r.ok).toBe(true);
    const profile = seccompProfile('x64')!;
    expect((r.facts as { vm: { toolSeccomp: unknown } }).vm.toolSeccomp).toEqual({ name: profile.name, digest: profile.digest, mode: 2, filters: 1, noNewPrivs: 1 });
  });

  it('reports a guest memcg OOM kill as the memory limit stopping the tool', async () => {
    const r = await setup('oom', stash).run();
    expect(r.ok).toBe(false);
    expect(r.detail).toBe(`tool stopped by the guest memory limit: oom-kill at memory.max ${256 - VM_GUEST_RESERVE_MB} MiB (guest 256 MiB); exit signal 9`);
    expect(teardown(r)).toEqual({ processGone: true, cgroupRemoved: true, workDirRemoved: true });
  });

  it('rejects a guest with a network interface', async () => {
    const r = await setup('nic', stash).run();
    expect(r.ok).toBe(false);
    expect(r.detail).toBe('guest had network interfaces eth0; vm runs get none');
  });

  // Two full stand-in runs, one ending in SIGSEGV (the host's core-dump handler
  // runs on the CI image): 2-5 s on node 26, over vitest's 5 s default. The budget
  // is the harness's; no assertion here is about time.
  it('a VMM crash or a guest that never reports is a failed run, never a success, and leaves nothing behind', { timeout: 20_000 }, async () => {
    const { run, backend, workRoot } = setup('crash', stash);
    const crashed = await run();
    expect(crashed.ok).toBe(false);
    expect(crashed.detail).toMatch(/^vm produced no result: guest wrote no result \(output drive has no result header\); vmm exit SIGSEGV$/);
    expect(teardown(crashed)).toEqual({ processGone: true, cgroupRemoved: true, workDirRemoved: true });
    expect(backend.active()).toEqual([]);
    expect(existsSync(workRoot) ? readdirSync(workRoot) : []).toEqual([]);
    const silent = await setup('no-result', stash).run();
    expect(silent.ok).toBe(false);
    expect(silent.detail).toMatch(/^vm produced no result: guest wrote no result .*; vmm exit 0$/);
  });
});

/*
 * Teardown on the host, with the VMM in a real run cgroup (needs a delegated
 * cgroup v2 parent, RUNNER_VM_CGROUP_PARENT; required under WASLA_REQUIRE_KVM=1,
 * so the KVM job cannot pass these by skipping). The stand-in VMM does what a
 * compromised or buggy VMM could: leave a process behind that escaped its
 * process group and session, or leave the run's cgroup in a state the host
 * cannot remove. Neither may survive the run unnoticed.
 */
const DELEGATED = process.env.RUNNER_VM_CGROUP_PARENT ?? '';
const REQUIRE_CGROUP = process.env.WASLA_REQUIRE_KVM === '1';
// A subtree of our own, so the stuck leaf these tests create on purpose never
// shows up in the KVM suite's "no run cgroup left behind" checks running in
// parallel against the delegated parent itself.
const CGROUP_PARENT = ((): string => {
  if (!probeCgroupParent(DELEGATED || undefined).ok) return '';
  const own = join(DELEGATED, `teardown-tests-${process.pid}`);
  mkdirSync(own, { recursive: true });
  return own;
})();
const cgroupReady = CGROUP_PARENT !== '' && probeCgroupParent(CGROUP_PARENT).ok;

describe('host teardown with a run cgroup (stand-in VMM)', () => {
  it.runIf(REQUIRE_CGROUP)('has a delegated cgroup v2 parent (WASLA_REQUIRE_KVM=1)', () => {
    expect(probeCgroupParent(DELEGATED || undefined)).toMatchObject({ ok: true });
    expect(cgroupReady).toBe(true);
  });

  afterAll(() => {
    if (CGROUP_PARENT && existsSync(CGROUP_PARENT)) rmdirSync(CGROUP_PARENT);
  });

  const stash = join(mkdtempSync(join(tmpdir(), 'wasla-stash-')), 'unused.bin');
  const leaves = (runId: string): string[] => readdirSync(CGROUP_PARENT).filter((d) => d.startsWith(`run-${runId}-`));
  const deadOrZombie = async (pid: number, withinMs: number): Promise<boolean> => {
    const deadline = Date.now() + withinMs;
    for (;;) {
      try {
        process.kill(pid, 0);
      } catch (e) {
        if ((e as NodeJS.ErrnoException).code === 'ESRCH') return true;
        throw e;
      }
      try {
        // /proc/<pid>/stat: "pid (comm) S ..."; the state follows the last ')'.
        const stat = readFileSync(`/proc/${pid}/stat`, 'utf8');
        if (stat.slice(stat.lastIndexOf(')') + 2, stat.lastIndexOf(')') + 3) === 'Z') return true;
      } catch (e) {
        // Only "the process is gone" counts as dead (it exited between the two reads). Any other read error
        // (EACCES, EIO, ...) is not evidence of death and fails the test.
        const code = (e as NodeJS.ErrnoException).code;
        if (code === 'ENOENT' || code === 'ESRCH') return true;
        throw e;
      }
      if (Date.now() >= deadline) return false;
      await new Promise((r) => setTimeout(r, 20));
    }
  };
  const alive = (mark: string): boolean => {
    try {
      return execFileSync('pgrep', ['-f', `^/bin/sleep ${mark.replace(/\./g, '\\.')}$`], { encoding: 'utf8' }).trim() !== '';
    } catch {
      return false; // pgrep exits 1 when nothing matches
    }
  };

  it.runIf(cgroupReady)('a process the VMM left behind outside its process group and session is killed with the run cgroup', async () => {
    const runId = `escape-${process.pid}`;
    const r = await setup('escape', stash, CGROUP_PARENT).run(runId);
    // The escapee really started (its own session, so a process-group kill misses it)...
    const pid = Number(readFileSync(`${stash}.escapee`, 'utf8'));
    expect(pid).toBeGreaterThan(1);
    // ...and the run cgroup reached it anyway: it is gone once the run returns.
    // A process killed through cgroup.kill is dead at once but stays a zombie until init reaps it
    // (it was reparented when the stand-in VMM died); kill(pid, 0) still succeeds on a zombie. Wait,
    // bounded, for ESRCH or the zombie state; a process still running after 2 s fails the test.
    expect(await deadOrZombie(pid, 2_000)).toBe(true);
    expect(teardown(r)).toEqual({ processGone: true, cgroupRemoved: true, workDirRemoved: true });
    expect(alive(ESCAPE_MARK)).toBe(false);
    expect(leaves(runId)).toEqual([]);
  });

  it.runIf(cgroupReady)('a run cgroup the host cannot remove fails the run: never a result, never an attestation', { timeout: 30_000 }, async () => {
    const runId = `stuck-${process.pid}`;
    try {
      const r = await setup('stuck-cgroup', stash, CGROUP_PARENT).run(runId);
      expect(r.ok).toBe(false);
      expect(r.attestation).toBeUndefined();
      expect(r.output).toBeUndefined();
      expect(r.detail).toMatch(/^vm instance not fully destroyed \(process gone: true, cgroup removed: false, work dir removed: true\): .*not removed after \d+ms: EBUSY$/);
      expect(teardown(r)).toEqual({ processGone: true, cgroupRemoved: false, workDirRemoved: true });
    } finally {
      for (const leaf of leaves(runId)) {
        rmdirSync(join(CGROUP_PARENT, leaf, 'stuck'));
        rmdirSync(join(CGROUP_PARENT, leaf));
      }
    }
    expect(leaves(runId)).toEqual([]);
  });
});
