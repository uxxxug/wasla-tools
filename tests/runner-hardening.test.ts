import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readdirSync, rmdirSync, writeFileSync } from 'node:fs';
import { createServer, type Server } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import type { IsolationProfile, ToolRecord } from '../src/contracts.js';
import { createRunCgroup, probeCgroupParent } from '../src/runner/cgroup.js';
import { isNonPublicAddress, parseAllowlist } from '../src/runner/egress.js';
import { sha256File } from '../src/runner/local.js';
import { measureBaselines } from '../src/runner/rlimit.js';
import { createSandboxRunner, sandboxAvailable, type SandboxRunnerOptions } from '../src/runner/sandbox.js';
import {
  AUDIT_ARCH_X86_64,
  CLONE_NS_FLAGS,
  DENIED_X86_64,
  LAST_REVIEWED_X86_64,
  PERSONALITY_ALLOWED,
  SOCKET_FAMILIES_ALLOWED,
  SOCKET_FAMILIES_BELOW,
  SOCKETPAIR_FAMILIES_ALLOWED,
  UNASSIGNED_X86_64,
  ENOSYS,
  EPERM,
  evaluate,
  SECCOMP_RET_ALLOW,
  SECCOMP_RET_ERRNO,
  SECCOMP_RET_KILL_PROCESS,
  seccompProfile,
} from '../src/runner/seccomp.js';
import { enforcementGaps, requirementFor, TIER_REQUIREMENTS, UNISOLATED, type Enforcement } from '../src/runner/tiers.js';
import { manifest } from './fixtures.js';

const profile = seccompProfile('x64')!;

describe('seccomp profile (compiled cBPF, evaluated)', () => {
  const run = (nr: number, args: number[] = [], arch = AUDIT_ARCH_X86_64) => evaluate(profile.program, { nr, arch, args });

  it('allows ordinary syscalls', () => {
    for (const nr of [0 /* read */, 1 /* write */, 9 /* mmap */, 59 /* execve */, 231 /* exit_group */, 41 /* socket */]) {
      expect(run(nr)).toBe(SECCOMP_RET_ALLOW);
    }
  });

  it('denies every listed escape syscall with EPERM', () => {
    for (const [name, nr] of Object.entries(DENIED_X86_64)) {
      expect(run(nr), name).toBe(SECCOMP_RET_ERRNO | EPERM);
    }
    expect(Object.keys(DENIED_X86_64)).toEqual(expect.arrayContaining(['ptrace', 'mount', 'unshare', 'setns', 'bpf', 'keyctl', 'io_uring_setup', 'userfaultfd', 'init_module']));
  });

  it('denies clone with any namespace flag but allows thread/fork clones', () => {
    const CLONE_THREAD_FLAGS = 0x3d0f00; // VM|FS|FILES|SIGHAND|THREAD|SYSVSEM|SETTLS|PARENT_SETTID|CHILD_CLEARTID
    expect(run(56, [CLONE_THREAD_FLAGS])).toBe(SECCOMP_RET_ALLOW);
    expect(run(56, [17 /* SIGCHLD: fork */])).toBe(SECCOMP_RET_ALLOW);
    for (const flag of [0x00020000, 0x02000000, 0x04000000, 0x08000000, 0x10000000, 0x20000000, 0x40000000]) {
      expect(CLONE_NS_FLAGS & flag).toBe(flag);
      expect(run(56, [17 | flag])).toBe(SECCOMP_RET_ERRNO | EPERM);
    }
  });

  it('answers syscalls newer than the reviewed table with ENOSYS (closed tail)', () => {
    // Before: a syscall added by a newer kernel was allowed by default.
    expect(LAST_REVIEWED_X86_64).toBe(467);
    for (const nr of [468, 469, 470, 500, 1000, 0x3fffffff]) expect(run(nr), String(nr)).toBe(SECCOMP_RET_ERRNO | ENOSYS);
    // The reviewed range stays as reviewed: allowed, unless listed.
    for (const nr of [436 /* close_range */, 439 /* faccessat2 */, 441 /* epoll_pwait2 */, 452 /* fchmodat2 */, 462 /* mseal */]) {
      expect(run(nr), String(nr)).toBe(SECCOMP_RET_ALLOW);
    }
    expect(run(LAST_REVIEWED_X86_64)).toBe(SECCOMP_RET_ERRNO | EPERM); // open_tree_attr is denied, not ENOSYS
  });

  it('denies what Docker\'s default profile does not allow without capabilities, with no exception', () => {
    // moby/profiles seccomp/default.json @ 9ee3204f0d0cfa19ca2c6a7b0fcf5a2b353954ae, x86_64 names from
    // linux arch/x86/entry/syscalls/syscall_64.tbl up to 467 that the profile does not allow
    // unconditionally (cap- or argument-gated rules do not count: the sandbox runs with --cap-drop ALL).
    const dockerNotAllowed = ['_sysctl', 'acct', 'add_key', 'afs_syscall', 'bpf', 'chroot', 'clock_settime', 'clone', 'clone3', 'create_module', 'delete_module', 'fanotify_init', 'finit_module', 'fsconfig', 'fsmount', 'fsopen', 'fspick', 'get_kernel_syms', 'get_mempolicy', 'getpmsg', 'init_module', 'io_uring_enter', 'io_uring_register', 'io_uring_setup', 'ioperm', 'iopl', 'kcmp', 'kexec_file_load', 'kexec_load', 'keyctl', 'lookup_dcookie', 'lsm_get_self_attr', 'lsm_list_modules', 'lsm_set_self_attr', 'mbind', 'migrate_pages', 'mount', 'mount_setattr', 'move_mount', 'move_pages', 'nfsservctl', 'open_by_handle_at', 'open_tree', 'open_tree_attr', 'perf_event_open', 'personality', 'pidfd_getfd', 'pivot_root', 'process_madvise', 'putpmsg', 'query_module', 'quotactl', 'quotactl_fd', 'reboot', 'request_key', 'security', 'set_mempolicy', 'set_mempolicy_home_node', 'setdomainname', 'sethostname', 'setns', 'settimeofday', 'socket', 'socketpair', 'swapoff', 'swapon', 'sysfs', 'syslog', 'tuxcall', 'umount2', 'unshare', 'uprobe', 'uselib', 'userfaultfd', 'ustat', 'vhangup', 'vserver'];
    // Checked by their own argument rules below, not by the table.
    const byArgument = new Set(['clone', 'clone3', 'personality', 'socket', 'socketpair']);
    for (const name of dockerNotAllowed) {
      if (byArgument.has(name)) continue;
      expect(DENIED_X86_64[name], name).toBeDefined();
      expect(run(DENIED_X86_64[name]!), name).toBe(SECCOMP_RET_ERRNO | EPERM);
    }
    // Stricter than Docker on purpose (Docker allows these from kernel 4.8 or unconditionally).
    for (const name of ['ptrace', 'process_vm_readv', 'process_vm_writev', 'name_to_handle_at', 'adjtimex', 'clock_adjtime']) {
      expect(run(DENIED_X86_64[name]!), name).toBe(SECCOMP_RET_ERRNO | EPERM);
    }
  });

  it('allows personality only for the values Docker allows', () => {
    expect([...PERSONALITY_ALLOWED]).toEqual([0x0, 0x8, 0x20000, 0x20008, 0xffffffff]);
    for (const v of PERSONALITY_ALLOWED) expect(run(135, [v]), String(v)).toBe(SECCOMP_RET_ALLOW);
    for (const v of [0x0040000 /* ADDR_NO_RANDOMIZE */, 0x0400000 /* READ_IMPLIES_EXEC */, 0x0200000 /* MMAP_PAGE_ZERO */, 0x1]) {
      expect(run(135, [v]), String(v)).toBe(SECCOMP_RET_ERRNO | EPERM);
    }
    // The accumulator is not left holding the argument: a later syscall still takes its own path.
    expect(run(56 /* clone */, [0x10000000 /* NEWUSER */])).toBe(SECCOMP_RET_ERRNO | EPERM);
  });

  it('allows socket and socketpair only for the address families Docker allows (AF_ALG and AF_VSOCK refused)', () => {
    // moby/profiles @ 9ee3204f: socket family < 3 or one of these; socketpair AF_UNIX or AF_TIPC.
    expect(SOCKET_FAMILIES_BELOW).toBe(3);
    expect([...SOCKET_FAMILIES_ALLOWED]).toEqual([7, 8, 9, 10, 13, 14, 15, 16, 17, 18, 21, 22, 24, 26, 27, 28, 29, 30, 31, 32, 33, 35, 36, 39, 41, 42, 43, 44, 45]);
    expect([...SOCKETPAIR_FAMILIES_ALLOWED]).toEqual([1, 30]);
    const allowed = new Set<number>([0, 1, 2, ...SOCKET_FAMILIES_ALLOWED]);
    for (let family = 0; family <= 64; family++) {
      expect(run(41, [family]), `socket(${family})`).toBe(allowed.has(family) ? SECCOMP_RET_ALLOW : SECCOMP_RET_ERRNO | EPERM);
    }
    expect(run(41, [38 /* AF_ALG */])).toBe(SECCOMP_RET_ERRNO | EPERM);
    expect(run(41, [40 /* AF_VSOCK */])).toBe(SECCOMP_RET_ERRNO | EPERM);
    expect(run(41, [17 /* AF_PACKET */])).toBe(SECCOMP_RET_ALLOW); // Docker allows it; no CAP_NET_RAW in the sandbox
    for (const family of [0, 2, 10, 38, 40]) expect(run(53, [family]), `socketpair(${family})`).toBe(SECCOMP_RET_ERRNO | EPERM);
    for (const family of SOCKETPAIR_FAMILIES_ALLOWED) expect(run(53, [family]), `socketpair(${family})`).toBe(SECCOMP_RET_ALLOW);
    // The argument paths leave later rules intact.
    expect(run(56 /* clone */, [0x10000000 /* NEWUSER */])).toBe(SECCOMP_RET_ERRNO | EPERM);
    expect(run(0 /* read */)).toBe(SECCOMP_RET_ALLOW);
  });

  it('answers the unassigned 337..423 block with ENOSYS, and keeps its neighbours', () => {
    expect(UNASSIGNED_X86_64).toEqual({ first: 337, last: 423 });
    for (const nr of [337, 380, 423]) expect(run(nr), String(nr)).toBe(SECCOMP_RET_ERRNO | ENOSYS);
    expect(run(334 /* rseq */)).toBe(SECCOMP_RET_ALLOW);
    expect(run(335 /* uretprobe */)).toBe(SECCOMP_RET_ALLOW);
    expect(run(336 /* uprobe */)).toBe(SECCOMP_RET_ERRNO | EPERM);
    expect(run(424 /* pidfd_send_signal */)).toBe(SECCOMP_RET_ALLOW);
  });

  it('answers clone3 with ENOSYS so libc falls back to the checked clone', () => {
    expect(run(435)).toBe(SECCOMP_RET_ERRNO | ENOSYS);
  });

  it('kills a foreign ABI and the x32 ABI instead of guessing', () => {
    expect(run(0, [], 0x40000003 /* i386 */)).toBe(SECCOMP_RET_KILL_PROCESS);
    expect(run(0x40000000 + 101)).toBe(SECCOMP_RET_KILL_PROCESS);
  });

  it('is reproducible and has no profile for unknown architectures', () => {
    expect(seccompProfile('x64')!.digest).toBe(profile.digest);
    expect(profile.digest).toMatch(/^sha256:[0-9a-f]{64}$/);
    expect(seccompProfile('riscv64')).toBeNull();
  });
});

describe('risk tier requirements', () => {
  const p = (risk: IsolationProfile['risk'], network: IsolationProfile['network'] = 'none') =>
    ({ risk, network, networkAllowlist: [], memoryMb: 1, cpus: 1, pids: 1, filesystem: 'read-only', secrets: [], requiresHumanApproval: false, internalOnly: false, reasons: [] }) as IsolationProfile;
  const sandboxed: Enforcement = { runner: 'bubblewrap', level: 'namespace-sandbox', seccomp: profile.digest, cgroup: true, network: 'none' };

  it('defines a boundary for every tier and a VM for critical', () => {
    expect(Object.keys(TIER_REQUIREMENTS).sort()).toEqual(['critical', 'high', 'low', 'medium']);
    expect(TIER_REQUIREMENTS.critical.level).toBe('vm');
    for (const tier of ['low', 'medium', 'high', 'critical'] as const) {
      expect(TIER_REQUIREMENTS[tier].seccomp).toBe(true);
      expect(TIER_REQUIREMENTS[tier].hostNetwork).toBe(false);
    }
    expect(requirementFor('low').cgroup).toBe(false);
    expect(requirementFor('low', { production: true }).cgroup).toBe(true);
    expect(requirementFor('medium').cgroup).toBe(true);
  });

  it('accepts a sandbox that meets the tier and names every gap otherwise', () => {
    expect(enforcementGaps(p('high'), sandboxed)).toEqual([]);
    expect(enforcementGaps(p('critical'), sandboxed).join()).toMatch(/requires a vm boundary/);
    expect(enforcementGaps(p('low'), UNISOLATED).join()).toMatch(/namespace-sandbox boundary.*seccomp.*no network/);
    expect(enforcementGaps(p('medium'), { ...sandboxed, cgroup: false }).join()).toMatch(/cgroup/);
    expect(enforcementGaps(p('low'), { ...sandboxed, cgroup: false })).toEqual([]);
    expect(enforcementGaps(p('low'), { ...sandboxed, cgroup: false }, { production: true }).join()).toMatch(/cgroup/);
    expect(enforcementGaps(p('low', 'egress-allowlist'), { ...sandboxed, network: 'host' }).join()).toMatch(/allowlist/);
    expect(enforcementGaps(p('low'), undefined).join()).toMatch(/attested no enforcement/);
  });
});

describe('egress allowlist parsing and address rules', () => {
  it('parses exact hosts and refuses wildcards, IP literals and non-https schemes', () => {
    expect(parseAllowlist(['api.example.com', 'Files.Example.com:8443', 'https://x.example.org/path'])).toEqual([
      { host: 'api.example.com', port: 443 },
      { host: 'files.example.com', port: 8443 },
      { host: 'x.example.org', port: 443 },
    ]);
    for (const bad of ['*.example.com', '10.0.0.1', 'http://a.example.com', 'a.example.com:0', 'a b', '']) {
      expect(() => parseAllowlist([bad]), bad).toThrow();
    }
  });

  it('classifies loopback, private, link-local, metadata, CGNAT and ULA as non-public', () => {
    for (const ip of ['127.0.0.1', '10.1.2.3', '172.16.0.1', '192.168.1.1', '169.254.169.254', '100.64.0.1', '0.0.0.0', '::1', 'fd00::1', 'fe80::1', '::ffff:10.0.0.1', '224.0.0.1', 'not-an-ip']) {
      expect(isNonPublicAddress(ip), ip).toBe(true);
    }
    for (const ip of ['1.1.1.1', '8.8.8.8', '2606:4700:4700::1111']) expect(isNonPublicAddress(ip), ip).toBe(false);
  });

  it('classifies every IPv6 spelling of a non-public address as non-public', () => {
    // Before: only the dotted `::ffff:a.b.c.d` form was unwrapped, and only the
    // first group was inspected, so these were treated as public destinations.
    for (const ip of [
      '::ffff:7f00:1', // ::ffff:127.0.0.1 written in hex
      '::ffff:a9fe:a9fe', // metadata 169.254.169.254
      '0:0:0:0:0:ffff:10.0.0.1',
      '::127.0.0.1', // IPv4-compatible
      '::7f00:1',
      '::ffff:0:127.0.0.1', // IPv4-translated
      '0:0:0:0:0:0:0:1', // loopback, long form
      '0::0',
      'fec0::1', // site-local
      '2002:7f00:1::1', // 6to4 embedding 127.0.0.1
      '2001:0:4136:e378::1', // Teredo
      '2001:10::1', // ORCHID
      '64:ff9b:1::1', // local-use NAT64
      '100::1', // discard
      '3fff::1', // documentation (RFC 9637)
      'fe80::1%eth0', // zone id
      '1:2:3', // malformed
      '1::2::3',
    ]) {
      expect(isNonPublicAddress(ip), ip).toBe(true);
    }
    for (const ip of ['2606:4700:4700::1111', '2a00:1450:4001:82a::200e', '::ffff:8.8.8.8', '::ffff:808:808', '2001:4860:4860::8888']) {
      expect(isNonPublicAddress(ip), ip).toBe(false);
    }
  });
});

describe('cgroup probe fails closed', () => {
  it('names why a parent is unusable', () => {
    expect(probeCgroupParent(undefined)).toMatchObject({ ok: false, reason: expect.stringMatching(/no cgroup parent/) });
    expect(probeCgroupParent('/tmp')).toMatchObject({ ok: false, reason: expect.stringMatching(/not under/) });
    expect(probeCgroupParent('/sys/fs/cgroup/../etc')).toMatchObject({ ok: false });
    expect(probeCgroupParent('/sys/fs/cgroup/does-not-exist-wasla')).toMatchObject({ ok: false });
  });
});

// ---------------------------------------------------------------------------
// Kernel integration: these run against real bubblewrap, seccomp and cgroups.

function sandboxWorks(): boolean {
  if (!sandboxAvailable()) return false;
  return spawnSync('/usr/bin/bwrap', ['--unshare-all', '--ro-bind', '/', '/', '--', '/usr/bin/true']).status === 0;
}
const works = sandboxWorks();
if (process.env.WASLA_REQUIRE_SANDBOX === '1' && !works) {
  throw new Error('WASLA_REQUIRE_SANDBOX=1 but bubblewrap cannot create namespaces on this host');
}
const cgroupParent = process.env.WASLA_CGROUP_PARENT;
const cgroupProbe = probeCgroupParent(cgroupParent);
// CI sets WASLA_REQUIRE_CGROUP=1 so a missing delegation fails instead of skipping.
if (process.env.WASLA_REQUIRE_CGROUP === '1' && !cgroupProbe.ok) {
  throw new Error(`WASLA_REQUIRE_CGROUP=1 but cgroup v2 delegation is unusable: ${cgroupProbe.reason}`);
}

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

async function run(body: string, prof: Partial<IsolationProfile> = {}, extra: Partial<SandboxRunnerOptions> = {}, timeoutMs = 20_000, signal = new AbortController().signal) {
  const dir = mkdtempSync(join(tmpdir(), 'wasla-hard-'));
  const file = join(dir, 'tool.js');
  writeFileSync(file, body);
  const runner = createSandboxRunner({ commands: { 'acme/echo': { interpreter: process.execPath, artifactPath: file } }, ...extra });
  return runner.execute({
    runId: 'run-hard',
    tool: tool(sha256File(file)),
    isolation: { ...baseProfile, ...prof },
    capability: 'text.extract',
    input: { text: 'hi' },
    timeoutMs,
    signal,
  });
}

/** Low tier runs without cgroup outside production; with a delegated parent it gets one. */
const cg = (): Partial<SandboxRunnerOptions> => (cgroupProbe.ok ? { cgroupParent } : {});

// The no-cgroup (RLIMIT_DATA) mode needs the interpreter's measured
// baseline: a once-per-process runner startup cost that the entry point
// awaits before listening (SandboxExecutor.ready). Paid here, not by the
// first test that happens to run without a cgroup.
beforeAll(async () => {
  if (works) await measureBaselines([process.execPath], { bwrapPath: '/usr/bin/bwrap', prlimitPath: '/usr/bin/prlimit' });
}, 60_000);

describe.runIf(works)('sandbox runner: seccomp is loaded and enforced', () => {
  it('runs under seccomp filter mode and attests the profile digest', async () => {
    const r = await run(`process.stdout.write(JSON.stringify(require('fs').readFileSync('/proc/self/status','utf8').match(/^Seccomp:\\s*(\\d)/m)[1]))`, {}, cg());
    expect(r).toMatchObject({ ok: true, output: '2' });
    expect(r.enforcement).toMatchObject({ runner: 'bubblewrap', level: 'namespace-sandbox', seccomp: profile.digest, network: 'none' });
  });

  it('blocks creating a user namespace inside the sandbox (unshare/clone flags)', async () => {
    const r = await run(
      `const r=require('child_process').spawnSync('/usr/bin/unshare',['--user','--map-root-user','/usr/bin/true'],{encoding:'utf8'});process.stdout.write(JSON.stringify({status:r.status,err:r.stderr}))`,
      {},
      cg(),
    );
    expect(r.ok).toBe(true);
    const out = r.output as { status: number; err: string };
    expect(out.status).not.toBe(0);
    expect(out.err).toMatch(/Operation not permitted/);
  });

  it('refuses AF_ALG and AF_VSOCK sockets inside the sandbox, and keeps AF_UNIX and AF_INET working', async () => {
    // Kernel-level check of the socket family filter. python3 comes from the read-only /usr bind.
    const py = "import socket,json\nr={}\nfor n,f,t in (('alg',38,5),('vsock',40,1),('unix',1,1),('inet',2,1)):\n  try:\n    socket.socket(f,t).close(); r[n]='ok'\n  except OSError as e:\n    r[n]=e.errno\nprint(json.dumps(r))";
    const r = await run(
      `const r=require('child_process').spawnSync('/usr/bin/python3',['-c',${JSON.stringify(py)}],{encoding:'utf8'});process.stdout.write(r.stdout||JSON.stringify({err:r.stderr,status:r.status}))`,
      {},
      cg(),
    );
    expect(r.ok).toBe(true);
    expect(r.output).toEqual({ alg: 1 /* EPERM */, vsock: 1 /* EPERM */, unix: 'ok', inet: 'ok' });
  });

  it('keeps threads working (clone3 falls back to the checked clone)', async () => {
    const r = await run(
      `const {Worker}=require('worker_threads');const w=new Worker('require("worker_threads").parentPort.postMessage(21*2)',{eval:true});w.on('message',m=>{process.stdout.write(JSON.stringify(m));process.exit(0)})`,
      {},
      cg(),
    );
    expect(r).toMatchObject({ ok: true, output: 42 });
  });

  it('refuses a medium-risk tool when no cgroup is usable, and production without delegation', async () => {
    const r = await run(`1`, { risk: 'medium' }, { cgroupParent: '/sys/fs/cgroup/does-not-exist-wasla' });
    expect(r.ok).toBe(false);
    expect(r.detail).toMatch(/medium-risk tools require cgroup v2 resource limits.*not executed/);
    expect(() => createSandboxRunner({ commands: {}, production: true, cgroupParent: '/sys/fs/cgroup/does-not-exist-wasla' })).toThrow(/production runner requires delegated cgroup v2/);
  });

  it('redacts injected secret values from details and output', async () => {
    const r = await run(`process.stderr.write('leak '+process.env.API_KEY);process.stdout.write(JSON.stringify({k:process.env.API_KEY}));process.exit(3)`, { secrets: ['API_KEY'] }, { ...cg(), secrets: { API_KEY: 'sk-live-123456' } });
    expect(r.ok).toBe(false);
    expect(r.detail).toContain('[REDACTED]');
    expect(JSON.stringify(r)).not.toContain('sk-live-123456');
  });
});

describe.runIf(works)('sandbox runner: enforced egress allowlist through the runner proxy', () => {
  let upstream: Server;
  let port = 0;
  beforeAll(async () => {
    upstream = createServer((s) => s.on('data', (d) => s.end(`pong:${d.toString()}`)));
    await new Promise<void>((r) => upstream.listen(0, '127.0.0.1', () => r()));
    port = (upstream.address() as { port: number }).port;
  });
  afterAll(() => upstream.close());

  const client = (target: string, directPort?: number) => `
    const net=require('net');const out={};
    const tunnel=(t)=>new Promise(res=>{const s=net.connect(3128,'127.0.0.1');let buf='';
      s.on('connect',()=>s.write('CONNECT '+t+' HTTP/1.1\\r\\nHost: '+t+'\\r\\n\\r\\n'));
      s.on('data',d=>{buf+=d;if(buf.includes('\\r\\n\\r\\n')&&!s.sent){s.sent=1;if(buf.startsWith('HTTP/1.1 200')){buf='';s.write('ping')}else{s.destroy();res(buf.split('\\r\\n')[0])}}else if(s.sent&&buf.startsWith('pong')){s.destroy();res(buf)}});
      s.on('error',e=>res('error:'+e.code));});
    (async()=>{out.allowed=await tunnel(${JSON.stringify(target)});out.denied=await tunnel('evil.example.com:443');
      out.direct=await new Promise(r=>{const s=net.connect(${directPort ?? 9},'127.0.0.1');s.on('connect',()=>{s.destroy();r('connected')});s.on('error',e=>r(e.code))});
      out.env=process.env.HTTPS_PROXY;process.stdout.write(JSON.stringify(out))})()`;

  it('lets the tool reach only the allowlisted destination, through the proxy, and logs every decision', async () => {
    const r = await run(
      client(`upstream.test:${port}`, port),
      { network: 'egress-allowlist', networkAllowlist: [`upstream.test:${port}`] },
      { ...cg(), egress: { enabled: true, allowNonPublic: true, lookup: async () => ['127.0.0.1'] } },
    );
    expect(r.ok).toBe(true);
    const out = r.output as Record<string, string>;
    expect(out.allowed).toBe('pong:ping');
    expect(out.denied).toBe('HTTP/1.1 403 Forbidden');
    // the sandbox's 127.0.0.1 is its own loopback: the host port is unreachable directly
    expect(out.direct).toBe('ECONNREFUSED');
    expect(out.env).toBe('http://127.0.0.1:3128');
    expect(r.enforcement?.network).toBe('egress-proxy');
    const log = (r.facts?.egress ?? []) as Array<{ host: string; decision: string; bytesUp?: number }>;
    expect(log.find((e) => e.host === 'upstream.test')).toMatchObject({ decision: 'allowed', bytesUp: 4 });
    expect(log.find((e) => e.host === 'evil.example.com')).toMatchObject({ decision: 'denied' });
  });

  it('refuses an allowlisted name that resolves to a non-public address', async () => {
    const r = await run(
      client(`upstream.test:${port}`),
      { network: 'egress-allowlist', networkAllowlist: [`upstream.test:${port}`] },
      { ...cg(), egress: { enabled: true, lookup: async () => ['127.0.0.1'] } },
    );
    expect(r.ok).toBe(true);
    expect((r.output as Record<string, string>).allowed).toBe('HTTP/1.1 403 Forbidden');
    expect(JSON.stringify(r.facts?.egress)).toMatch(/non-public address/);
  });

  it('refuses malformed allowlists before starting anything', async () => {
    const opts = { ...cg(), egress: { enabled: true } };
    expect((await run(`1`, { network: 'egress-allowlist', networkAllowlist: [] }, opts)).detail).toMatch(/empty allowlist/);
    expect((await run(`1`, { network: 'egress-allowlist', networkAllowlist: ['*.example.com'] }, opts)).detail).toMatch(/no wildcard/);
  });
});

describe.runIf(works && cgroupProbe.ok)('sandbox runner: cgroup v2 limits and accounting', () => {
  const opts = (): Partial<SandboxRunnerOptions> => ({ cgroupParent });

  it('runs a medium-risk tool inside its own cgroup and reports accounting', async () => {
    const r = await run(`process.stdout.write(JSON.stringify(require('fs').readFileSync('/proc/self/cgroup','utf8').trim()))`, { risk: 'medium', memoryMb: 512, pids: 32, cpus: 1 }, opts());
    expect(r.ok).toBe(true);
    expect(r.enforcement?.cgroup).toBe(true);
    const usage = r.facts?.cgroup as { memoryPeakBytes: number; cpuUsageUsec: number; limits: { memoryMaxBytes: number; pidsMax: number; cpuMax: string } };
    expect(usage.limits).toEqual({ memoryMaxBytes: 512 * 1024 * 1024, pidsMax: 32, cpuMax: '100000 100000' });
    expect(usage.memoryPeakBytes).toBeGreaterThan(0);
    expect(usage.cpuUsageUsec).toBeGreaterThan(0);
  });

  it('kills a tool at memory.max and reports the OOM kill', async () => {
    const r = await run(`const a=[];for(;;)a.push(Buffer.alloc(1e7,1))`, { risk: 'medium', memoryMb: 128 }, opts());
    expect(r.ok).toBe(false);
    expect(r.detail).toMatch(/oom kill/);
    expect((r.facts?.cgroup as { oomKills: number }).oomKills).toBeGreaterThan(0);
  });

  it('caps the process tree at pids.max', async () => {
    const r = await run(
      `const {spawn}=require('child_process');let fail=0;const kids=[];for(let i=0;i<60;i++){try{const c=spawn('/usr/bin/sleep',['5']);c.on('error',()=>fail++);kids.push(c)}catch{fail++}}setTimeout(()=>{kids.forEach(k=>k.kill());process.stdout.write(JSON.stringify({fail}))},500)`,
      { risk: 'medium', pids: 16 },
      opts(),
    );
    expect(r.ok).toBe(true);
    expect((r.output as { fail: number }).fail).toBeGreaterThan(0);
    const peak = (r.facts?.cgroup as { pidsPeak: number | null }).pidsPeak;
    if (peak !== null) expect(peak).toBeLessThanOrEqual(16);
  });

  // Test files run in parallel and share the cgroup parent, so these assert on
  // THIS run's cgroup, never on the parent's whole listing (another file's
  // run may legitimately be alive there at the same moment).
  it('kills detached descendants on timeout and leaves no cgroup behind', async () => {
    const before = new Set(readdirSync(cgroupParent!));
    const r = await run(
      `require('child_process').spawn('/usr/bin/sleep',['60'],{detached:true,stdio:'ignore'}).unref();setInterval(()=>{},1000)`,
      { risk: 'medium' },
      opts(),
      1_500,
    );
    expect(r.ok).toBe(false);
    expect(r.detail).toMatch(/killed after 1500ms$/);
    const usage = r.facts?.cgroup as { removed: boolean; leak?: string; pidsPeak: number | null };
    // rmdir succeeds only on an empty cgroup: removed proves the detached
    // sleep (in its own session, outside the process group) is dead too.
    expect(usage.removed, usage.leak).toBe(true);
    expect(r.facts?.cleanupError).toBeUndefined();
    if (usage.pidsPeak !== null) expect(usage.pidsPeak).toBeGreaterThanOrEqual(2);
    expect(readdirSync(cgroupParent!).filter((d) => d.startsWith('run-run-hard-') && !before.has(d))).toEqual([]);
  });

  it('kills detached descendants on cancel and leaves no cgroup behind', async () => {
    const before = new Set(readdirSync(cgroupParent!));
    const controller = new AbortController();
    setTimeout(() => controller.abort(), 700);
    const r = await run(
      `require('child_process').spawn('/usr/bin/sleep',['60'],{detached:true,stdio:'ignore'}).unref();setInterval(()=>{},1000)`,
      { risk: 'medium' },
      opts(),
      30_000,
      controller.signal,
    );
    expect(r).toMatchObject({ ok: false, detail: 'cancelled' });
    expect((r.facts?.cgroup as { removed: boolean }).removed).toBe(true);
    expect(readdirSync(cgroupParent!).filter((d) => d.startsWith('run-run-hard-') && !before.has(d))).toEqual([]);
  });

  it('removes the cgroup after a tool exits with an error, with a descendant still running', async () => {
    const before = new Set(readdirSync(cgroupParent!));
    const r = await run(`require('child_process').spawn('/usr/bin/sleep',['60'],{detached:true,stdio:'ignore'}).unref();process.exit(7)`, { risk: 'medium' }, opts());
    expect(r.ok).toBe(false);
    expect(r.detail).toMatch(/^exit 7/);
    expect((r.facts?.cgroup as { removed: boolean }).removed).toBe(true);
    expect(readdirSync(cgroupParent!).filter((d) => d.startsWith('run-run-hard-') && !before.has(d))).toEqual([]);
  });

  it('reports a cgroup it cannot remove instead of dropping it silently', async () => {
    // A child cgroup keeps the leaf non-empty, so rmdir fails (EBUSY) even
    // though no process is left: teardown must say so, not give up quietly.
    const cg = createRunCgroup(cgroupParent!, 'run-hard-leak', { memoryMb: 64, pids: 8, cpus: 1 }, undefined, 300);
    mkdirSync(join(cg.dir, 'pin'));
    try {
      const usage = await cg.finish();
      expect(usage.removed).toBe(false);
      expect(usage.leak).toMatch(/not removed after 300ms: EBUSY/);
    } finally {
      rmdirSync(join(cg.dir, 'pin'));
      rmdirSync(cg.dir);
    }
  });

  it('a production runner runs a low-risk tool with every control on', async () => {
    const r = await run(`process.stdout.write('1')`, {}, { cgroupParent, production: true });
    expect(r).toMatchObject({ ok: true, output: 1 });
    expect(r.enforcement).toMatchObject({ cgroup: true, seccomp: profile.digest });
    expect(enforcementGaps(baseProfile, r.enforcement, { production: true })).toEqual([]);
  });

  it('production refuses host network and non-public egress even if configured', async () => {
    expect((await run(`1`, { network: 'host' }, { cgroupParent, production: true, allowHostNetwork: true })).detail).toMatch(/host network not allowed/);
    expect(
      (await run(`1`, { network: 'egress-allowlist', networkAllowlist: ['a.example.com'] }, { cgroupParent, production: true, egress: { enabled: true, allowNonPublic: true } })).detail,
    ).toMatch(/non-public egress/);
  });
});
