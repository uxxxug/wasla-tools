// Disk I/O limits (cgroup io.max) and the degraded RLIMIT_DATA memory mode.
import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, rmdirSync, statSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import type { IsolationProfile, ToolRecord } from '../src/contracts.js';
import { blockDevicesFor, DEFAULT_IO_LIMITS, probeCgroupParent, splitDev } from '../src/runner/cgroup.js';
import { sha256File } from '../src/runner/local.js';
import { BASELINE_STEP_MB, MAX_BASELINE_MB, measureBaselines, measureDataBaselineMb, MIB, PROBE_TIMEOUT_MS, startsUnder } from '../src/runner/rlimit.js';
import { createSandboxRunner, sandboxAvailable, type SandboxRunnerOptions } from '../src/runner/sandbox.js';
import { manifest } from './fixtures.js';

const works = sandboxAvailable() && spawnSync('/usr/bin/bwrap', ['--unshare-all', '--ro-bind', '/', '/', '--', '/usr/bin/true']).status === 0;
const cgroupParent = process.env.WASLA_CGROUP_PARENT;
const probe = probeCgroupParent(cgroupParent);
const ioDelegated = probe.ok && probe.io.ok;
// CI delegates io and sets WASLA_REQUIRE_IO=1 so a missing io controller fails instead of skipping.
if (process.env.WASLA_REQUIRE_IO === '1' && !ioDelegated) {
  throw new Error(`WASLA_REQUIRE_IO=1 but the io controller is not usable: ${probe.ok ? (probe.io as { reason: string }).reason : probe.reason}`);
}
const tools = { bwrapPath: '/usr/bin/bwrap', prlimitPath: '/usr/bin/prlimit' };

const baseProfile: IsolationProfile = {
  risk: 'low',
  memoryMb: 256,
  cpus: 1,
  pids: 64,
  network: 'none',
  networkAllowlist: [],
  filesystem: 'read-only',
  secrets: [],
  requiresHumanApproval: false,
  internalOnly: false,
  reasons: [],
};

function tool(digest: string): ToolRecord {
  const m = manifest({ id: 'acme/echo' });
  return { manifest: { ...m, source: { ...m.source, digest } }, state: 'available', evidenceIds: [], history: [] } as ToolRecord;
}

async function run(body: string, prof: Partial<IsolationProfile> = {}, extra: Partial<SandboxRunnerOptions> = {}, timeoutMs = 30_000) {
  const dir = mkdtempSync(join(tmpdir(), 'wasla-res-'));
  const file = join(dir, 'tool.js');
  writeFileSync(file, body);
  const runner = createSandboxRunner({ commands: { 'acme/echo': { interpreter: process.execPath, artifactPath: file } }, ...extra });
  return runner.execute({
    runId: 'run-res',
    tool: tool(sha256File(file)),
    isolation: { ...baseProfile, ...prof },
    capability: 'text.extract',
    input: { text: 'hi' },
    timeoutMs,
    signal: new AbortController().signal,
  });
}

describe('block device resolution for io.max', () => {
  it('splits a Linux dev_t into major:minor', () => {
    expect(splitDev(0xfe00n)).toEqual([254, 0]);
    expect(splitDev((8n << 8n) | 1n)).toEqual([8, 1]);
    // large minors use the high bits (glibc encoding)
    expect(splitDev((259n << 8n) | (0x12n) | (0x345n << 20n))).toEqual([259, 0x34512]);
  });

  it('resolves a partition to its whole disk and reports paths without a block device', () => {
    const st = statSync('/usr', { bigint: true });
    const [major, minor] = splitDev(st.dev);
    const sys = mkdtempSync(join(tmpdir(), 'wasla-sysblock-'));
    mkdirSync(join(sys, 'disk', 'part1'), { recursive: true });
    writeFileSync(join(sys, 'disk', 'dev'), '8:0\n');
    writeFileSync(join(sys, 'disk', 'part1', 'partition'), '1\n');
    writeFileSync(join(sys, 'disk', 'part1', 'dev'), `${major}:${minor}\n`);
    symlinkSync(join(sys, 'disk', 'part1'), join(sys, `${major}:${minor}`));
    expect(blockDevicesFor(['/usr'], sys)).toEqual({ devices: ['8:0'], unbacked: [] });
    // /proc is a pseudo filesystem: major 0, nothing to throttle
    expect(blockDevicesFor(['/proc'], sys)).toEqual({ devices: [], unbacked: ['/proc'] });
  });

  it('fails closed when a partition cannot be resolved to a disk', () => {
    const [major, minor] = splitDev(statSync('/usr', { bigint: true }).dev);
    const sys = mkdtempSync(join(tmpdir(), 'wasla-sysblock-'));
    mkdirSync(join(sys, 'broken', 'part1'), { recursive: true });
    writeFileSync(join(sys, 'broken', 'part1', 'partition'), '1\n');
    symlinkSync(join(sys, 'broken', 'part1'), join(sys, `${major}:${minor}`));
    expect(() => blockDevicesFor(['/usr'], sys)).toThrow(/cannot resolve the disk/);
  });
});

describe.runIf(works)('RLIMIT_DATA in the degraded (no cgroup) memory mode', () => {
  // Runner startup cost, paid once per process (the entry point awaits it
  // before listening); measured here so no single test is charged with it.
  beforeAll(async () => {
    await measureBaselines([process.execPath], tools);
  }, 60_000);

  it('measures the interpreter reservation and gives the tool memoryMb on top of it', async () => {
    const baseline = (await measureBaselines([process.execPath], tools)).get(process.execPath)!;
    expect(baseline).toBeGreaterThan(0);
    expect(baseline).toBeLessThan(MAX_BASELINE_MB);
    // a 128 MiB buffer fits a 256 MiB profile even when the runtime reserves
    // hundreds of MiB for itself (Node 26's V8 code range)
    const r = await run(`const b=Buffer.alloc(128*1024*1024,1);process.stdout.write(String(b[1]))`);
    expect(r).toMatchObject({ ok: true, output: 1 });
    expect(r.enforcement?.cgroup).toBe(false);
    expect(r.facts?.memory).toEqual({ mode: 'rlimit-data', limitBytes: (256 + baseline) * MIB, interpreterBaselineBytes: baseline * MIB });
  });

  it('still kills a tool that allocates past memoryMb + baseline', async () => {
    const r = await run(`const a=[];for(;;)a.push(Buffer.alloc(1e7,1))`);
    expect(r.ok).toBe(false);
  });

  it('refuses an interpreter that cannot start under the ceiling: measurement, readiness and runs fail closed', async () => {
    await expect(measureDataBaselineMb('/usr/bin/false', tools)).rejects.toThrow(/does not start/);
    const dir = mkdtempSync(join(tmpdir(), 'wasla-res-'));
    const file = join(dir, 'tool.js');
    writeFileSync(file, '1');
    const runner = createSandboxRunner({ commands: { 'acme/echo': { interpreter: '/usr/bin/false', artifactPath: file } } });
    await expect(runner.ready).rejects.toThrow(/does not start/);
    const r = await runner.execute({
      runId: 'run-res',
      tool: tool(sha256File(file)),
      isolation: baseProfile,
      capability: 'text.extract',
      input: null,
      timeoutMs: 5_000,
      signal: new AbortController().signal,
    });
    expect(r.ok).toBe(false);
    expect(r.detail).toMatch(/RLIMIT_DATA baseline measurement failed.*not executed/);
  });

  it('returns the minimal limit: the interpreter starts at the baseline and not one step below', async () => {
    const mb = (await measureBaselines([process.execPath], tools)).get(process.execPath)!;
    expect(mb % BASELINE_STEP_MB).toBe(0);
    expect(await startsUnder(process.execPath, mb, tools)).toBe(true);
    expect(await startsUnder(process.execPath, mb - BASELINE_STEP_MB, tools)).toBe(false);
  });

  it('does not block the event loop while measuring', async () => {
    let ticks = 0;
    const timer = setInterval(() => (ticks += 1), 10);
    const started = Date.now();
    await measureDataBaselineMb(process.execPath, tools);
    clearInterval(timer);
    // A synchronous search would let no timer fire at all.
    expect(ticks).toBeGreaterThan((Date.now() - started) / 10 / 4);
    // A full, uncached measurement: on Node 22 it includes one probe that
    // hangs until PROBE_TIMEOUT_MS (documented in rlimit.ts), plus ~10 fast
    // probes. Bounded explicitly by that cost, not by the 5 s default.
  }, PROBE_TIMEOUT_MS + 15_000);
});

describe.runIf(works && probe.ok)('memory mode with a cgroup', () => {
  it('attests memory.max as the memory bound', async () => {
    const r = await run(`process.stdout.write('1')`, {}, { cgroupParent });
    expect(r.ok).toBe(true);
    expect(r.facts?.memory).toEqual({ mode: 'cgroup', limitBytes: 256 * MIB });
  });
});

describe.runIf(works && ioDelegated)('cgroup io.max', () => {
  it('writes io.max for the backing disks, reads it back and reports io.stat', async () => {
    const r = await run(`process.stdout.write('1')`, { risk: 'medium' }, { cgroupParent });
    expect(r.ok).toBe(true);
    expect(r.enforcement).toMatchObject({ cgroup: true, io: true });
    const io = (r.facts?.cgroup as { io: { limits: Record<string, string>; stat: Record<string, unknown> } }).io;
    const devices = Object.keys(io.limits);
    expect(devices.length).toBeGreaterThan(0);
    const { rbpsBytes, wbpsBytes, riops, wiops } = DEFAULT_IO_LIMITS;
    for (const d of devices) expect(io.limits[d]).toBe(`rbps=${rbpsBytes} wbps=${wbpsBytes} riops=${riops} wiops=${wiops}`);
    expect(r.facts?.io).toBeUndefined();
  });

  it('throttles disk reads to rbps', async () => {
    // The artifact itself is padded to 8 MiB, so the tool reads a file that no
    // other process maps. It flushes the freshly written copy (dirty pages
    // cannot be dropped), drops its pages from the page cache
    // (posix_fadvise DONTNEED via dd iflag=nocache), then re-reads them from
    // disk; at 2 MiB/s that takes about 4 s.
    const body = `const {spawnSync}=require('child_process');const fs=require('fs');const f=__filename;const fd=fs.openSync(f,'r');fs.fdatasyncSync(fd);fs.closeSync(fd);spawnSync('/usr/bin/dd',['if='+f,'iflag=nocache','count=0']);const t=Date.now();const r=spawnSync('/usr/bin/dd',['if='+f,'of=/dev/null','bs=1M'],{encoding:'utf8'});process.stdout.write(JSON.stringify({status:r.status,ms:Date.now()-t,err:r.stderr.slice(-200)}))\n//${'x'.repeat(8 * MIB)}\n`;
    const r = await run(body, { risk: 'medium', memoryMb: 512 }, { cgroupParent, io: { rbpsBytes: 2 * MIB } }, 60_000);
    expect(r.ok, r.detail).toBe(true);
    const out = r.output as { status: number; ms: number; err: string };
    expect(out.status, out.err).toBe(0);
    expect(out.ms).toBeGreaterThan(2_500);
    const io = (r.facts?.cgroup as { io: { stat: Record<string, { rbytes: number }> } }).io;
    expect(Object.values(io.stat).reduce((n, s) => n + s.rbytes, 0)).toBeGreaterThanOrEqual(6 * MIB);
  });

  it('the same read is not throttled at the default limits', async () => {
    const body = `const {spawnSync}=require('child_process');const fs=require('fs');const f=__filename;const fd=fs.openSync(f,'r');fs.fdatasyncSync(fd);fs.closeSync(fd);spawnSync('/usr/bin/dd',['if='+f,'iflag=nocache','count=0']);const t=Date.now();const r=spawnSync('/usr/bin/dd',['if='+f,'of=/dev/null','bs=1M']);process.stdout.write(JSON.stringify({status:r.status,ms:Date.now()-t}))\n//${'x'.repeat(8 * MIB)}\n`;
    const r = await run(body, { risk: 'medium', memoryMb: 512 }, { cgroupParent }, 60_000);
    expect(r.ok, r.detail).toBe(true);
    expect((r.output as { ms: number }).ms).toBeLessThan(2_500);
  });

  it('refuses invalid io limits at construction', () => {
    expect(() => createSandboxRunner({ commands: {}, cgroupParent, io: { rbpsBytes: 0 } })).toThrow(/positive integer/);
  });
});

describe.runIf(works && ioDelegated)('io controller not delegated: degraded mode and required mode', () => {
  // runs/<x> enables memory, pids and cpu but not io for its child <x>/<y>,
  // so <y> is a delegated parent without the io controller.
  const outer = cgroupParent ? join(cgroupParent, `noio-${process.pid}`) : '';
  const inner = join(outer, 'parent');
  beforeAll(() => {
    mkdirSync(outer);
    writeFileSync(join(outer, 'cgroup.subtree_control'), '+memory +pids +cpu');
    mkdirSync(inner);
  });
  afterAll(() => {
    for (const d of [inner, outer]) if (existsSync(d)) rmdirSync(d);
  });

  it('runs with io unavailable, attests io: false and says why', async () => {
    const p = probeCgroupParent(inner);
    expect(p).toMatchObject({ ok: true, io: { ok: false } });
    const r = await run(`process.stdout.write('1')`, { risk: 'medium' }, { cgroupParent: inner });
    expect(r.ok).toBe(true);
    expect(r.enforcement).toMatchObject({ cgroup: true, io: false });
    expect((r.facts?.io as { unavailable: string }).unavailable).toMatch(/io controller not delegated/);
  });

  it('a runner that requires io limits refuses to start', () => {
    expect(() => createSandboxRunner({ commands: {}, cgroupParent: inner, io: { required: true } })).toThrow(/requires cgroup io.max limits/);
  });
});
