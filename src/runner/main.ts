/**
 * Runner process entry point (production path).
 *
 * Starts the authenticated runner HTTP surface (`http.ts`) over the
 * bubblewrap sandbox runner (`sandbox.ts`). Configuration is out of band:
 *
 * | Variable | Meaning |
 * | --- | --- |
 * | `RUNNER_TOKEN` | bearer token (>= 16 chars); required |
 * | `RUNNER_COMMANDS_FILE` | JSON `{ "<tool id>": { "artifactPath", "interpreter"?, "interpreterDigest"?, "args"? } }`; required |
 * | `RUNNER_PORT` / `RUNNER_HOST` | listen address; default `127.0.0.1:9100`; production refuses a non-loopback host (`runnerListenAddress`) |
 * | `RUNNER_SECRET_<NAME>` | secret value injected only into tools whose profile names `<NAME>` |
 * | `RUNNER_ALLOW_UNISOLATED=1` | development only: fall back to the unsandboxed local runner; refused when `NODE_ENV=production` |
 * | `WASLA_TOOLS_ENV` | `production` or `development`, required unless `NODE_ENV=production`/`RUNNER_PRODUCTION=1` (then production); contradictions refused (`src/posture.ts`) |
 * | `RUNNER_CGROUP_PARENT` | delegated cgroup v2 directory for per-run cgroups; required in production |
 * | `RUNNER_IO_RBPS` / `RUNNER_IO_WBPS` / `RUNNER_IO_RIOPS` / `RUNNER_IO_WIOPS` | per-run cgroup `io.max` limits (bytes/s, IO/s); defaults 100 MiB/s, 50 MiB/s, 4000, 2000 |
 * | `RUNNER_REQUIRE_IO_LIMITS=1` | refuse to start unless the cgroup parent delegates the `io` controller (otherwise runs are degraded to no disk I/O limit, attested `io: false`) |
 * | `RUNNER_EGRESS` | `1` enables the egress allowlist proxy, `0` disables it; on by default in production |
 * | `RUNNER_VM_URL` / `RUNNER_VM_TOKEN` | VM runner host for `critical` tools; without it critical tools are refused |
 *
 * It refuses to start when the sandbox is unavailable (fail closed), so a
 * production runner can never silently degrade to host execution. In
 * production it also refuses to start without a usable cgroup v2 delegation
 * and a seccomp profile for the host architecture, and every run passes the
 * tier router (`tiered.ts`), which refuses `critical` tools unless a VM
 * runner is configured and discards results whose attested enforcement is
 * below the tool's tier.
 */

import { readFileSync } from 'node:fs';
import { createRunnerServer, runnerListenAddress } from './http.js';
import { runnerClient, runnerUrlTransportGap } from './client.js';
import { createLocalRunner, type RunnerCommand } from './local.js';
import { createSandboxRunner, sandboxAvailable } from './sandbox.js';
import { createTieredExecutor } from './tiered.js';
import { postureFromEnv } from '../posture.js';

function positiveInt(env: NodeJS.ProcessEnv, name: string): number | undefined {
  const raw = env[name];
  if (raw === undefined || raw === '') return undefined;
  const n = Number(raw);
  if (!Number.isInteger(n) || n <= 0) throw new Error(`${name} must be a positive integer`);
  return n;
}

export function runnerFromEnv(env: NodeJS.ProcessEnv = process.env) {
  const token = env.RUNNER_TOKEN ?? '';
  // Cheap configuration errors first, before any sandbox probing.
  if (token.length < 16) throw new Error('runner token must be set and at least 16 characters');
  const file = env.RUNNER_COMMANDS_FILE;
  if (!file) throw new Error('RUNNER_COMMANDS_FILE is required');
  const commands = JSON.parse(readFileSync(file, 'utf8')) as Record<string, RunnerCommand>;
  const secrets: Record<string, string> = {};
  for (const [key, value] of Object.entries(env)) {
    if (key.startsWith('RUNNER_SECRET_') && value !== undefined) secrets[key.slice('RUNNER_SECRET_'.length)] = value;
  }
  const production = postureFromEnv(env) === 'production';
  const listen = runnerListenAddress(env, 9100, production);
  if (production && env.RUNNER_ALLOW_UNISOLATED === '1') {
    throw new Error('RUNNER_ALLOW_UNISOLATED is refused in production');
  }
  if (production && env.RUNNER_VM_URL) {
    const gap = runnerUrlTransportGap(env.RUNNER_VM_URL);
    if (gap) throw new Error(`production: RUNNER_VM_URL ${gap}`);
  }
  const vm = env.RUNNER_VM_URL ? runnerClient({ url: env.RUNNER_VM_URL, token: env.RUNNER_VM_TOKEN }) : undefined;
  let mode: 'sandbox' | 'unisolated';
  let executor: import('../orchestrator.js').Executor;
  let ready: Promise<void> = Promise.resolve();
  if (sandboxAvailable()) {
    const sandbox = createSandboxRunner({
      commands,
      secrets,
      production,
      cgroupParent: env.RUNNER_CGROUP_PARENT,
      io: {
        rbpsBytes: positiveInt(env, 'RUNNER_IO_RBPS'),
        wbpsBytes: positiveInt(env, 'RUNNER_IO_WBPS'),
        riops: positiveInt(env, 'RUNNER_IO_RIOPS'),
        wiops: positiveInt(env, 'RUNNER_IO_WIOPS'),
        required: env.RUNNER_REQUIRE_IO_LIMITS === '1',
      },
      egress: { enabled: env.RUNNER_EGRESS === '1' || (production && env.RUNNER_EGRESS !== '0') },
    });
    ready = sandbox.ready;
    executor = createTieredExecutor({ sandbox, vm, production });
    mode = 'sandbox';
  } else if (env.RUNNER_ALLOW_UNISOLATED === '1' && !production) {
    const local = createLocalRunner({ commands });
    const none = { runs: true, boundary: 'none' as const, reason: 'development only: unisolated local runner' };
    executor = Object.assign(local, {
      capabilities: async () => ({
        runner: 'local-unisolated',
        production: false,
        tiers: { low: { ...none }, medium: { ...none }, high: { ...none }, critical: { runs: false, boundary: null, reason: 'critical-risk tools require a VM runner' } },
      }),
    });
    mode = 'unisolated';
  } else {
    throw new Error('sandbox (bwrap/prlimit/taskset) unavailable; refusing to start an unisolated runner');
  }
  const capabilities = executor.capabilities?.bind(executor);
  const { server } = createRunnerServer({
    token,
    executor,
    ...(capabilities ? { capabilities: async () => ({ ...(await capabilities()), production }) } : {}),
    // The VM runner host has its own latch; engaging here engages it too, so
    // a critical tool already running in a microVM is killed, not orphaned.
    ...(vm ? { onKillSwitch: (engaged: boolean, reason: string) => vm.killSwitch(engaged, reason) } : {}),
  });
  return { server, mode, production, vm: Boolean(vm), ready, listen };
}

const isMain = process.argv[1]?.endsWith('runner/main.js') || process.argv[1]?.endsWith('runner/main.ts');
if (isMain) {
  const { server, mode, ready, listen } = runnerFromEnv();
  const { host, port } = listen;
  // Listen only once every configured command can run (fail closed).
  ready.then(
    () => {
      server.listen(port, host, () => {
        process.stdout.write(`${JSON.stringify({ msg: 'runner listening', host, port, mode })}\n`);
      });
    },
    (error: Error) => {
      process.stderr.write(`${JSON.stringify({ msg: 'runner refused to start', error: error.message })}\n`);
      process.exit(1);
    },
  );
}
