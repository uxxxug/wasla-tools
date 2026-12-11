// Production-like smoke test of the BUILT runner (dist/), the artifact a
// deployment runs. It starts `dist/runner/main.js` with NODE_ENV=production
// and a delegated cgroup v2 parent, then drives it over HTTP exactly as the
// control plane does, and fails unless:
//   - a low-risk tool runs and the runner attests namespace-sandbox +
//     seccomp + cgroup + no network, with cgroup accounting in the facts;
//   - a critical-risk tool is refused (no VM runner configured);
//   - an egress-allowlist tool reaches only the proxy, which denies a
//     destination that is not on the allowlist;
//   - the runner refuses to start in production without a cgroup parent;
//   - with RUNNER_REQUIRE_IO_LIMITS=1 (CI): the run is attested `io: true`
//     and the cgroup facts carry the io.max limits that were read back.
// Usage: RUNNER_CGROUP_PARENT=/sys/fs/cgroup/... node scripts/prod-smoke.mjs
import { spawn, spawnSync } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const root = new URL('..', import.meta.url).pathname;
const parent = process.env.RUNNER_CGROUP_PARENT;
if (!parent) {
  process.stderr.write('prod-smoke: RUNNER_CGROUP_PARENT is required\n');
  process.exit(1);
}
const dir = mkdtempSync(join(tmpdir(), 'wasla-smoke-'));
const toolFile = join(dir, 'tool.js');
writeFileSync(
  toolFile,
  `let s='';process.stdin.on('data',d=>s+=d).on('end',()=>{const i=JSON.parse(s);
   if(i&&i.probe==='egress'){const n=require('net').connect(3128,'127.0.0.1');let b='';
     n.on('connect',()=>n.write('CONNECT not-allowed.example.com:443 HTTP/1.1\\r\\n\\r\\n'));
     n.on('data',d=>{b+=d;if(b.includes('\\r\\n')){n.destroy();process.stdout.write(JSON.stringify({status:b.split('\\r\\n')[0]}))}});
     n.on('error',e=>process.stdout.write(JSON.stringify({status:'error:'+e.code})));return}
   process.stdout.write(JSON.stringify({text:String(i.text),length:String(i.text).length,seccomp:require('fs').readFileSync('/proc/self/status','utf8').match(/^Seccomp:\\s*(\\d)/m)[1]}))})`,
);
const digest = `sha256:${createHash('sha256').update(await import('node:fs').then((fs) => fs.readFileSync(toolFile))).digest('hex')}`;
const commands = join(dir, 'commands.json');
writeFileSync(commands, JSON.stringify({ 'smoke/echo': { artifactPath: toolFile, interpreter: process.execPath } }));
const token = randomBytes(24).toString('hex');
const port = 9300 + Math.floor(Math.random() * 500);
const requireIo = process.env.RUNNER_REQUIRE_IO_LIMITS === '1';
const baseEnv = { PATH: '/usr/bin:/bin', NODE_ENV: 'production', RUNNER_TOKEN: token, RUNNER_COMMANDS_FILE: commands, RUNNER_PORT: String(port), ...(requireIo ? { RUNNER_REQUIRE_IO_LIMITS: '1' } : {}) };

const failures = [];
const check = (cond, message) => {
  if (!cond) failures.push(message);
  process.stdout.write(`${cond ? 'ok  ' : 'FAIL'} ${message}\n`);
};

// 1. production without a cgroup parent must refuse to start
const refused = spawnSync(process.execPath, [join(root, 'dist/runner/main.js')], { env: baseEnv, encoding: 'utf8', timeout: 10_000 });
check(refused.status !== 0 && /requires delegated cgroup v2/.test(refused.stderr), 'production runner refuses to start without cgroup delegation');

// 2. start it properly
const child = spawn(process.execPath, [join(root, 'dist/runner/main.js')], { env: { ...baseEnv, RUNNER_CGROUP_PARENT: parent }, stdio: ['ignore', 'pipe', 'pipe'] });
let stderr = '';
child.stderr.on('data', (d) => (stderr += d));
const listening = await new Promise((resolve) => {
  const t = setTimeout(() => resolve(null), 10_000);
  child.stdout.on('data', (d) => {
    const line = d.toString().trim().split('\n').find((l) => l.includes('runner listening'));
    if (line) {
      clearTimeout(t);
      resolve(JSON.parse(line));
    }
  });
  child.on('exit', () => resolve(null));
});
check(listening?.mode === 'sandbox', `runner listening in sandbox mode${listening ? '' : ` (stderr: ${stderr.trim()})`}`);

const profile = (over = {}) => ({
  risk: 'low', memoryMb: 256, cpus: 1, pids: 64, network: 'none', networkAllowlist: [], filesystem: 'read-only', secrets: [],
  requiresHumanApproval: false, internalOnly: false, reasons: [], ...over,
});
const call = async (isolation, input) => {
  const res = await fetch(`http://127.0.0.1:${port}/v1/execute`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', authorization: `Bearer ${token}`, 'x-correlation-id': 'prod-smoke' },
    body: JSON.stringify({ runId: `smoke-${Date.now()}`, toolId: 'smoke/echo', capability: 'text.echo', input, isolation, timeoutMs: 20_000, expectedDigest: digest }),
  });
  return res.json();
};

try {
  if (listening) {
    const low = await call(profile(), { text: 'hello' });
    check(low.ok === true && low.output?.text === 'hello', `low-risk tool runs (${low.detail})`);
    check(low.output?.seccomp === '2', 'tool runs under seccomp filter mode');
    check(low.enforcement?.level === 'namespace-sandbox' && low.enforcement?.cgroup === true && /^sha256:/.test(low.enforcement?.seccomp ?? '') && low.enforcement?.network === 'none', `attested enforcement ${JSON.stringify(low.enforcement)}`);
    check(typeof low.facts?.cgroup?.memoryPeakBytes === 'number' && low.facts.cgroup.memoryPeakBytes > 0, 'cgroup accounting returned');
    check(low.facts?.memory?.mode === 'cgroup', `memory bound is cgroup memory.max (${JSON.stringify(low.facts?.memory)})`);
    if (requireIo) {
      const limits = low.facts?.cgroup?.io?.limits ?? {};
      check(low.enforcement?.io === true && Object.keys(limits).length > 0 && Object.values(limits).every((l) => /^rbps=\d+ wbps=\d+ riops=\d+ wiops=\d+$/.test(l)), `io.max applied and read back (${JSON.stringify(limits)})`);
    }
    const critical = await call(profile({ risk: 'critical' }), { text: 'x' });
    check(critical.ok === false && /critical-risk tools require a VM runner/.test(critical.detail), `critical-risk tool refused (${critical.detail})`);
    const egress = await call(profile({ risk: 'medium', network: 'egress-allowlist', networkAllowlist: ['allowed.example.com'] }), { probe: 'egress' });
    check(egress.ok === true && egress.output?.status === 'HTTP/1.1 403 Forbidden', `egress outside the allowlist denied by the proxy (${JSON.stringify(egress.output ?? egress.detail)})`);
    check(Array.isArray(egress.facts?.egress) && egress.facts.egress.some((e) => e.decision === 'denied'), 'egress decision logged in facts');
  }
} finally {
  child.kill('SIGTERM');
}

if (failures.length) {
  process.stderr.write(`prod-smoke failed:\n${failures.map((f) => `  - ${f}`).join('\n')}\n`);
  process.exit(1);
}
process.stdout.write('prod-smoke passed\n');
