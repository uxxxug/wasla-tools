import { spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { beforeAll, describe, expect, it } from 'vitest';
import type { IsolationProfile, ToolRecord } from '../src/contracts.js';
import { sha256File } from '../src/runner/local.js';
import { measureBaselines } from '../src/runner/rlimit.js';
import { createSandboxRunner, sandboxAvailable } from '../src/runner/sandbox.js';
import { manifest } from './fixtures.js';

/** bwrap is installed AND user namespaces are permitted on this host. */
function sandboxWorks(): boolean {
  if (!sandboxAvailable()) return false;
  const probe = spawnSync('/usr/bin/bwrap', ['--unshare-all', '--ro-bind', '/', '/', '--', '/usr/bin/true']);
  return probe.status === 0;
}
const works = sandboxWorks();
// CI sets WASLA_REQUIRE_SANDBOX=1 so a missing sandbox fails instead of skipping.
if (process.env.WASLA_REQUIRE_SANDBOX === '1' && !works) {
  throw new Error('WASLA_REQUIRE_SANDBOX=1 but bubblewrap cannot create namespaces on this host');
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

function script(body: string): string {
  const dir = mkdtempSync(join(tmpdir(), 'wasla-sbx-'));
  const file = join(dir, 'tool.js');
  writeFileSync(file, body);
  return file;
}

async function run(body: string, profile: Partial<IsolationProfile> = {}, extra: Parameters<typeof createSandboxRunner>[0] extends infer O ? Partial<O> : never = {}) {
  const file = script(body);
  const runner = createSandboxRunner({ commands: { 'acme/echo': { interpreter: process.execPath, artifactPath: file } }, ...extra });
  return runner.execute({
    runId: 'run-sbx',
    tool: tool(sha256File(file)),
    isolation: { ...baseProfile, ...profile },
    capability: 'text.extract',
    input: { text: 'hi' },
    timeoutMs: 20_000,
    signal: new AbortController().signal,
  });
}

// The no-cgroup (RLIMIT_DATA) mode needs the interpreter's measured
// baseline: a once-per-process runner startup cost that the entry point
// awaits before listening (SandboxExecutor.ready). Paid here, not by the
// first test that happens to run without a cgroup.
beforeAll(async () => {
  if (works) await measureBaselines([process.execPath], { bwrapPath: '/usr/bin/bwrap', prlimitPath: '/usr/bin/prlimit' });
}, 60_000);

describe.runIf(works)('sandbox runner (bubblewrap) enforces the isolation profile', () => {
  it('runs a real tool inside the sandbox and returns its JSON', async () => {
    const r = await run(`let s='';process.stdin.on('data',d=>s+=d).on('end',()=>process.stdout.write(JSON.stringify({got:JSON.parse(s).text,cwd:process.cwd(),file:__filename})))`);
    expect(r.ok).toBe(true);
    expect(r.output).toEqual({ got: 'hi', cwd: '/tool', file: '/tool/tool.js' });
  });

  it('has no network: only loopback exists and an outbound connect fails', async () => {
    const r = await run(
      `const os=require('os');const names=Object.keys(os.networkInterfaces());require('net').connect(53,'1.1.1.1').on('error',e=>{process.stdout.write(JSON.stringify({names,err:e.code}))}).on('connect',()=>process.stdout.write(JSON.stringify({names,err:null})))`,
    );
    expect(r.ok).toBe(true);
    const out = r.output as { names: string[]; err: string | null };
    expect(out.names.every((n) => n === 'lo')).toBe(true);
    expect(out.err).not.toBeNull();
  });

  it('cannot see the host home or repository, and cannot write /usr or /tool', async () => {
    const here = process.cwd();
    const r = await run(
      `const fs=require('fs');const t=(f)=>{try{f();return 'ok'}catch(e){return e.code}};process.stdout.write(JSON.stringify({repo:fs.existsSync(${JSON.stringify(here)}),usr:t(()=>fs.writeFileSync('/usr/x','1')),tool:t(()=>fs.writeFileSync('/tool/x','1')),tmp:t(()=>fs.writeFileSync('/tmp/x','1'))}))`,
    );
    expect(r.ok).toBe(true);
    expect(r.output).toEqual({ repo: false, usr: 'EROFS', tool: 'EROFS', tmp: 'ok' });
  });

  it('does not leak host environment variables; injects only the named secrets', async () => {
    process.env.WASLA_HOST_ONLY = 'leak';
    const r = await run(`process.stdout.write(JSON.stringify({host:process.env.WASLA_HOST_ONLY??null,a:process.env.API_KEY??null,b:process.env.OTHER??null}))`, { secrets: ['API_KEY'] }, {
      secrets: { API_KEY: 'k-1', OTHER: 'must-not-appear' },
    });
    delete process.env.WASLA_HOST_ONLY;
    expect(r.ok).toBe(true);
    expect(r.output).toEqual({ host: null, a: 'k-1', b: null });
  });

  it('refuses when a named secret is not provisioned', async () => {
    const r = await run(`process.stdout.write('null')`, { secrets: ['MISSING'] });
    expect(r.ok).toBe(false);
    expect(r.detail).toMatch(/secret MISSING is not provisioned/);
  });

  it('kills a tool that exceeds its memory limit', async () => {
    const r = await run(`const a=[];for(;;)a.push(Buffer.alloc(1e7,1))`, { memoryMb: 256 });
    expect(r.ok).toBe(false);
    expect(r.detail).toMatch(/exit/);
  });

  it('bounds the number of processes', async () => {
    const r = await run(
      `const {spawn}=require('child_process');let ok=0,fail=0;const kids=[];for(let i=0;i<40;i++){try{const c=spawn('/usr/bin/sleep',['5']);c.on('error',()=>fail++);kids.push(c);ok++}catch{fail++}}setTimeout(()=>{kids.forEach(k=>k.kill());process.stdout.write(JSON.stringify({ok,fail}))},500)`,
      { pids: 8 },
    );
    expect(r.ok).toBe(true);
    expect((r.output as { fail: number }).fail).toBeGreaterThan(0);
  });

  it('refuses profiles it cannot enforce', async () => {
    expect((await run(`1`, { network: 'egress-allowlist', networkAllowlist: ['api.example.com'] })).detail).toMatch(/egress allowlist cannot be enforced/);
    expect((await run(`1`, { network: 'host' })).detail).toMatch(/host network not allowed/);
    expect((await run(`1`, { risk: 'critical' })).detail).toMatch(/critical-risk tools require a VM runner/);
  });

  it('refuses profiles above the runner ceilings or with unknown modes', async () => {
    expect((await run(`1`, { memoryMb: 999_999 })).detail).toMatch(/above runner ceiling/);
    expect((await run(`1`, { pids: 100_000 })).detail).toMatch(/above runner ceiling/);
    expect((await run(`1`, { network: 'bridge' as never })).detail).toMatch(/unknown network mode/);
    expect((await run(`1`, { filesystem: 'host' as never })).detail).toMatch(/unknown filesystem mode/);
  });

  it('gives workspace tools a private writable /workspace', async () => {
    const r = await run(`require('fs').writeFileSync('w.txt','1');process.stdout.write(JSON.stringify(process.cwd()))`, { filesystem: 'workspace' });
    expect(r).toMatchObject({ ok: true, output: '/workspace' });
  });

  it('still refuses tampered bytes before the sandbox starts', async () => {
    const file = script(`process.stdout.write('null')`);
    const runner = createSandboxRunner({ commands: { 'acme/echo': { interpreter: process.execPath, artifactPath: file } } });
    const r = await runner.execute({
      runId: 'r',
      tool: tool(`sha256:${'0'.repeat(64)}`),
      isolation: baseProfile,
      capability: 'text.extract',
      input: null,
      timeoutMs: 5_000,
      signal: new AbortController().signal,
    });
    expect(r.ok).toBe(false);
    expect(r.detail).toMatch(/not executed/);
    expect(existsSync(file)).toBe(true);
  });
});
