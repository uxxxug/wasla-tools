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
import { chmodSync, existsSync, mkdtempSync, readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import type { IsolationProfile } from '../src/contracts.js';
import type { GuestImage } from '../src/runner/vm/contracts.js';
import { VM_GUEST_RESERVE_MB, firecrackerBackend } from '../src/runner/vm/firecracker.js';

const digestOf = (bytes: Buffer | string): string => `sha256:${createHash('sha256').update(bytes).digest('hex')}`;

type Mode = 'ok' | 'stale-run' | 'replay' | 'no-limits' | 'wider-limits' | 'oom' | 'crash' | 'no-result' | 'nic';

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

function setup(mode: Mode, stash: string) {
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

  it('a VMM crash or a guest that never reports is a failed run, never a success, and leaves nothing behind', async () => {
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
