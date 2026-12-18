/**
 * Firecracker backend checks that need no KVM: the guest wire protocol (and
 * its compatibility with the Python guest agent), the command table, pinned
 * asset verification and every refusal that happens before a VMM is spawned.
 * Real boots are in `runner-firecracker.kvm.test.ts`.
 */
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { chmodSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import type { IsolationProfile } from '../src/contracts.js';
import type { GuestImage, VMRunRequest } from '../src/runner/vm/contracts.js';
import {
  type FirecrackerAssets,
  firecrackerBackend,
  firecrackerCapability,
  validateVMCommand,
} from '../src/runner/vm/firecracker.js';
import { JOB_MAGIC, outputDriveBytes, parseResult, writeJobDrive, writeOutputDrive } from '../src/runner/vm/guest-protocol.js';
import { seccompProfile } from '../src/runner/seccomp.js';

const digestOf = (bytes: Buffer | string): string => `sha256:${createHash('sha256').update(bytes).digest('hex')}`;

function fakeAssets(): { assets: FirecrackerAssets; image: GuestImage; dir: string } {
  const dir = mkdtempSync(join(tmpdir(), 'wasla-fc-assets-'));
  const files: Record<keyof FirecrackerAssets, string> = {
    firecracker: join(dir, 'firecracker'),
    seccompFilter: join(dir, 'seccomp.bpf'),
    kernel: join(dir, 'vmlinux'),
    rootfs: join(dir, 'rootfs.squashfs'),
  };
  for (const [name, path] of Object.entries(files)) writeFileSync(path, `not a real ${name}\n`);
  chmodSync(files.firecracker, 0o755);
  const image: GuestImage = {
    backend: 'firecracker',
    imageRef: 'wasla-guest/test@1',
    kernelDigest: digestOf(readFileSync(files.kernel)),
    rootfsDigest: digestOf(readFileSync(files.rootfs)),
    vmmDigest: digestOf(readFileSync(files.firecracker)),
    vmmSeccompDigest: digestOf(readFileSync(files.seccompFilter)),
  };
  return { assets: files, image, dir };
}

function profile(overrides: Partial<IsolationProfile> = {}): IsolationProfile {
  return {
    risk: 'critical',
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
    ...overrides,
  };
}

describe('guest wire protocol', () => {
  it('frames jobs as magic + big-endian length + JSON, padded to whole MiB', () => {
    const dir = mkdtempSync(join(tmpdir(), 'wasla-proto-'));
    const path = join(dir, 'job.img');
    const size = writeJobDrive(path, {
      v: 1, runId: 'r', instanceId: 'i', capability: 'c',
      artifact: { name: 'tool.py', b64: '', digest: 'sha256:x' },
      args: [], input: { a: 1 }, timeoutMs: 1000, maxOutputBytes: 10, tmpfsMb: 8, pids: 8, toolMemoryMb: 32, workspace: false,
      toolSeccomp: { name: 'n', digest: 'sha256:x', b64: '' },
    });
    const bytes = readFileSync(path);
    expect(size % (1024 * 1024)).toBe(0);
    expect(bytes.length).toBe(size);
    expect(bytes.subarray(0, 8).equals(JOB_MAGIC)).toBe(true);
    const length = Number(bytes.readBigUInt64BE(8));
    expect(JSON.parse(bytes.subarray(16, 16 + length).toString('utf8'))).toMatchObject({ runId: 'r', input: { a: 1 } });
  });

  it('sizes the output drive for base64 stdout plus facts', () => {
    expect(outputDriveBytes(1_000_000)).toBeGreaterThanOrEqual(16 + Math.ceil(1_000_000 * 4 / 3));
    expect(outputDriveBytes(1) % (1024 * 1024)).toBe(0);
  });

  it('treats an untouched (zeroed) output drive as "no result"', () => {
    const dir = mkdtempSync(join(tmpdir(), 'wasla-proto-'));
    const path = join(dir, 'out.img');
    writeOutputDrive(path, 10);
    expect(() => parseResult(readFileSync(path))).toThrow(/no result header/);
  });

  it('rejects malformed, oversized and unknown results', () => {
    const head = (len: number) => {
      const b = Buffer.alloc(16);
      Buffer.from('WASLAR01').copy(b);
      b.writeBigUInt64BE(BigInt(len), 8);
      return b;
    };
    expect(() => parseResult(Buffer.concat([head(1000), Buffer.from('{}')]))).toThrow(/out of range/);
    expect(() => parseResult(Buffer.concat([head(3), Buffer.from('{x}')]))).toThrow(/not JSON/);
    const bad = Buffer.from(JSON.stringify({ v: 1, status: 'fine' }));
    expect(() => parseResult(Buffer.concat([head(bad.length), bad]))).toThrow(/unknown status/);
    const v2 = Buffer.from(JSON.stringify({ v: 2, status: 'exited' }));
    expect(() => parseResult(Buffer.concat([head(v2.length), v2]))).toThrow(/unknown version/);
  });

  it('round-trips with the real Python guest agent framing (read_job / write_result)', () => {
    const dir = mkdtempSync(join(tmpdir(), 'wasla-proto-'));
    const job = join(dir, 'job.img');
    const out = join(dir, 'out.img');
    writeJobDrive(job, {
      v: 1, runId: 'run-py', instanceId: 'vm-py', capability: 'c',
      artifact: { name: 't', b64: '', digest: 'sha256:x' },
      args: [], input: { text: 'مرحبا' }, timeoutMs: 1000, maxOutputBytes: 100, tmpfsMb: 8, pids: 8, toolMemoryMb: 32, workspace: false,
      toolSeccomp: { name: 'n', digest: 'sha256:x', b64: '' },
    });
    writeOutputDrive(out, 100);
    const script = [
      'import importlib.util, base64, sys',
      `spec = importlib.util.spec_from_file_location("agent", ${JSON.stringify(join(process.cwd(), 'guest/rootfs/agent.py'))})`,
      'agent = importlib.util.module_from_spec(spec); spec.loader.exec_module(agent)',
      `agent.JOB_DEV = ${JSON.stringify(job)}; agent.OUT_DEV = ${JSON.stringify(out)}`,
      'job = agent.read_job()',
      'agent.write_result({"v": 1, "status": "exited", "runId": job["runId"], "instanceId": job["instanceId"], "exitCode": 0, "stdoutB64": base64.b64encode(job["input"]["text"].encode()).decode()})',
    ].join('\n');
    execFileSync('python3', ['-I', '-S', '-B', '-c', script]);
    const result = parseResult(readFileSync(out));
    expect(result).toMatchObject({ status: 'exited', runId: 'run-py', instanceId: 'vm-py', exitCode: 0 });
    expect(result.stdout?.toString('utf8')).toBe('مرحبا');
  }, 20_000); // spawns a real python3; the 5 s harness default is too tight on a loaded runner
});

// Risk T-15: the guest agent's own code installs the host's filter on the tool process.
// This runs the real `ToolSeccomp` from guest/rootfs/agent.py on the CI host kernel (x86_64);
// the same assertions run inside a real guest in runner-firecracker.kvm.test.ts.
describe.skipIf(process.arch !== 'x64' || process.platform !== 'linux')('guest agent tool seccomp (real agent code, host kernel)', () => {
  const profile = seccompProfile('x64')!;
  const spec = { name: profile.name, digest: profile.digest, b64: profile.program.toString('base64') };
  const agentPath = JSON.stringify(join(process.cwd(), 'guest/rootfs/agent.py'));
  const probe = [
    'import json, socket',
    'def attempt(f, t):',
    '    try:',
    '        socket.socket(f, t).close(); return "ALLOWED"',
    '    except OSError as e:',
    '        import errno; return "blocked:" + errno.errorcode.get(e.errno, str(e.errno))',
    'st = {k: v.strip() for k, _, v in (l.partition(":") for l in open("/proc/self/status").read().splitlines()) if k in ("Seccomp", "NoNewPrivs")}',
    'print(json.dumps({"vsock": attempt(40, socket.SOCK_STREAM), "alg": attempt(38, socket.SOCK_SEQPACKET), "inet": attempt(socket.AF_INET, socket.SOCK_STREAM), "unix": attempt(socket.AF_UNIX, socket.SOCK_STREAM), "status": st}))',
  ].join('\n');
  const runAgent = (body: string): string => execFileSync('python3', ['-I', '-S', '-B', '-c', [
    'import importlib.util, json, subprocess, sys',
    `spec = importlib.util.spec_from_file_location("agent", ${agentPath})`,
    'agent = importlib.util.module_from_spec(spec); spec.loader.exec_module(agent)',
    body,
  ].join('\n')], { encoding: 'utf8' });

  it('installs the filter in the child before exec: AF_VSOCK and AF_ALG get EPERM, AF_INET/AF_UNIX work, and /proc shows it', () => {
    const out = runAgent([
      `ts = agent.ToolSeccomp(json.loads(${JSON.stringify(JSON.stringify(spec))}))`,
      `child = subprocess.Popen([sys.executable, "-I", "-S", "-c", ${JSON.stringify(probe)}], stdout=subprocess.PIPE, preexec_fn=ts.install, close_fds=True)`,
      'observed = agent.seccomp_status(child.pid)',
      'stdout, _ = child.communicate()',
      'print(json.dumps({"tool": json.loads(stdout), "observed": observed, "digest": ts.digest, "agent": agent.seccomp_status("self")}))',
    ].join('\n'));
    const r = JSON.parse(out) as { tool: Record<string, unknown>; observed: Record<string, number>; digest: string; agent: Record<string, number> };
    expect(r.tool).toMatchObject({ vsock: 'blocked:EPERM', alg: 'blocked:EPERM', inet: 'ALLOWED', unix: 'ALLOWED', status: { Seccomp: '2', NoNewPrivs: '1' } });
    expect(r.observed).toMatchObject({ Seccomp: 2, NoNewPrivs: 1 });
    expect(r.observed.Seccomp_filters).toBeGreaterThanOrEqual(1);
    expect(r.digest).toBe(profile.digest);
    // The agent itself stays unfiltered (it needs AF_VSOCK for the relay); only the tool is filtered.
    expect(r.agent.Seccomp).toBe(0);
  }, 20_000);

  it('refuses a job without a filter, with a program that does not match its digest, or that is not whole cBPF', () => {
    const tryLoad = (value: unknown): string => runAgent([
      'try:',
      `    agent.ToolSeccomp(json.loads(${JSON.stringify(JSON.stringify(value))})); print("accepted")`,
      'except ValueError as e:',
      '    print("refused: " + str(e))',
    ].join('\n')).trim();
    expect(tryLoad(null)).toBe('refused: job has no toolSeccomp; the tool would run without a seccomp filter');
    expect(tryLoad({ ...spec, digest: `sha256:${'0'.repeat(64)}` })).toBe('refused: toolSeccomp program does not match its digest');
    expect(tryLoad({ ...spec, b64: Buffer.from('1234567').toString('base64') })).toBe('refused: toolSeccomp program is not a whole cBPF program');
    expect(tryLoad({ ...spec, b64: '' })).toBe('refused: toolSeccomp program is not a whole cBPF program');
  }, 20_000);
});

describe('vm command table', () => {
  it('accepts an absolute artifact with a pinned interpreter', () => {
    expect(validateVMCommand('a/b', { artifactPath: '/opt/tools/b.py', interpreter: '/usr/bin/python3' }, ['/usr/bin/python3'])).toEqual([]);
  });

  it('rejects free-form commands, relative paths, foreign interpreters and bad args', () => {
    expect(validateVMCommand('a/b', { command: 'rm -rf /' } as never, [])).toContain('a/b: free-form "command" is not supported');
    expect(validateVMCommand('a/b', { artifactPath: 'b.py' }, [])).toContain('a/b: artifactPath must be an absolute path');
    expect(validateVMCommand('a/b', { artifactPath: '/b', interpreter: '/usr/bin/node' }, ['/usr/bin/python3'])[0]).toMatch(/not provided by the pinned guest image/);
    expect(validateVMCommand('a/b', { artifactPath: '/b', args: [1] as never }, [])).toContain('a/b: args must be an array of strings');
  });

  it('refuses to construct a backend over an invalid table', () => {
    const { image } = fakeAssets();
    expect(() => firecrackerBackend({ image, commands: { 'a/b': { artifactPath: 'rel' } } })).toThrow(/invalid vm command table/);
  });
});

describe('pinned asset verification', () => {
  it('is available only when KVM is present and every asset hashes to its pin', () => {
    const { assets, image } = fakeAssets();
    expect(firecrackerCapability({ image, assets, devicePresent: () => true, vmmJail: false })).toMatchObject({ available: true, kvm: true });
    expect(firecrackerCapability({ image, assets, devicePresent: () => true, vmmJail: { bwrapPath: '/nonexistent/bwrap' } })).toMatchObject({ available: false, reason: 'vmm-jail-unavailable' });
    expect(firecrackerCapability({ image, assets, devicePresent: () => false })).toMatchObject({ available: false, reason: 'kvm-unavailable' });
  });

  it('refuses a tampered kernel, rootfs, VMM or seccomp filter', () => {
    for (const name of ['kernel', 'rootfs', 'firecracker', 'seccompFilter'] as const) {
      const { assets, image } = fakeAssets();
      writeFileSync(assets[name], 'tampered\n');
      const probe = firecrackerCapability({ image, assets, devicePresent: () => true });
      expect(probe, name).toMatchObject({ available: false, reason: 'asset-digest-mismatch' });
    }
  });

  it('refuses a missing asset and a non-executable VMM', () => {
    const { assets, image } = fakeAssets();
    expect(firecrackerCapability({ image, assets: { ...assets, rootfs: '/nonexistent/rootfs' }, devicePresent: () => true })).toMatchObject({ reason: 'assets-missing' });
    chmodSync(assets.firecracker, 0o644);
    expect(firecrackerCapability({ image, assets, devicePresent: () => true })).toMatchObject({ reason: 'assets-missing', details: 'firecracker binary is not executable' });
  });
});

describe('refusals before any VMM is spawned', () => {
  const setup = (extra: Parameters<typeof firecrackerBackend>[0] extends infer O ? Partial<O> : never = {}) => {
    const { assets, image, dir } = fakeAssets();
    const artifact = join(dir, 'tool.py');
    writeFileSync(artifact, 'print("{}")\n');
    const artifactDigest = digestOf(readFileSync(artifact));
    const backend = firecrackerBackend({
      image, assets, devicePresent: () => true, interpreters: ['/usr/bin/python3'], vmmJail: false,
      commands: { 'acme/tool': { artifactPath: artifact, interpreter: '/usr/bin/python3' } },
      ...extra,
    });
    const run = (overrides: Partial<VMRunRequest> = {}, signal = new AbortController().signal) => backend.execute({
      runId: 'run-r', toolId: 'acme/tool', capability: 'c', input: {}, isolation: profile(), expectedDigest: artifactDigest,
      timeoutMs: 10_000, image, ...overrides, signal,
    });
    return { run, backend, assets, artifact, artifactDigest };
  };
  const refused = async (p: ReturnType<ReturnType<typeof setup>['run']>, detail: RegExp) => {
    const r = await p;
    expect(r.ok).toBe(false);
    expect(r.attestation).toBeUndefined();
    expect(r.detail).toMatch(detail);
    expect(r.lifecycle.map((e) => e.state)).toEqual(['queued', 'refused']);
  };

  it('refuses unknown tools, secrets, host network and out-of-range resources', async () => {
    const { run } = setup();
    await refused(run({ toolId: 'acme/other' }), /no command for acme\/other/);
    await refused(run({ isolation: profile({ secrets: ['K'] }) }), /receive no secrets/);
    await refused(run({ isolation: profile({ network: 'host' as never }) }), /never use the host network/);
    await refused(run({ isolation: profile({ network: 'egress-allowlist', networkAllowlist: ['a.example'] }) }), /egress proxy is disabled/);
    await refused(run({ isolation: profile({ memoryMb: 64 }) }), /below the vm minimum of 128/);
    await refused(run({ isolation: profile({ memoryMb: 8192 }) }), /above vm ceiling 4096/);
    await refused(run({ isolation: profile({ cpus: 8 }) }), /cpus 8 above vm ceiling 4/);
    await refused(run({ isolation: profile({ pids: 0 }) }), /pids must be a positive integer/);
    await refused(run({ timeoutMs: 1000 }), /below the vm minimum of 5000/);
  });

  it('refuses an artifact whose bytes are not the reviewed digest', async () => {
    const { run, artifact } = setup();
    writeFileSync(artifact, 'print("evil")\n');
    await refused(run(), /artifact digest sha256:[0-9a-f]{64} is not the reviewed/);
  });

  it('refuses a run already cancelled', async () => {
    const { run } = setup();
    const ac = new AbortController();
    ac.abort();
    await refused(run({}, ac.signal), /cancelled before start/);
  });

  it('refuses in production without the VMM jail', async () => {
    await refused(setup({ production: true, vmmJail: false }).run(), /require the VMM jail in production/);
  });

  it('refuses in production without a cgroup delegation and never allows non-public egress', async () => {
    await refused(setup({ production: true, vmmJail: { bwrapPath: '/bin/true' } }).run(), /require a cgroup v2 delegation in production/);
    const egress = setup({ production: true, vmmJail: { bwrapPath: '/bin/true' }, egress: { enabled: true, allowNonPublic: true } });
    await refused(egress.run({ isolation: profile({ network: 'egress-allowlist', networkAllowlist: ['a.example'] }) }), /non-public egress destinations are never allowed in production/);
  });

  it('re-hashes the pinned assets on every run and refuses when one changed', async () => {
    const { run, assets } = setup();
    writeFileSync(assets.rootfs, 'swapped after the probe\n');
    await refused(run(), /asset-digest-mismatch|rootfs digest .* is not the pinned/);
  });

  it('has nothing to kill when idle', () => {
    expect(setup().backend.killAll()).toBe(0);
  });
});
