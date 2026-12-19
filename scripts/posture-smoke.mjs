// F-7: the BUILT entry points refuse to start without an explicit posture.
// Runs after `npm run build` in CI. Each case must exit non-zero with the
// expected message before binding a port; a process that starts listening
// (timeout) is a failure.
import { spawnSync } from 'node:child_process';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const plane = join(root, 'dist', 'server.js');
const runner = join(root, 'dist', 'runner', 'main.js');
const vmRunner = join(root, 'dist', 'runner', 'vm', 'main.js');
const base = { PATH: process.env.PATH, TOOL_PLANE_TOKEN: 't'.repeat(32), PORT: '0', RUNNER_TOKEN: 'r'.repeat(32), RUNNER_COMMANDS_FILE: '/dev/null', RUNNER_PORT: '0' };

const cases = [
  { entry: plane, env: {}, expect: /WASLA_TOOLS_ENV is required/ },
  { entry: plane, env: { NODE_ENV: 'development' }, expect: /WASLA_TOOLS_ENV is required/ },
  { entry: plane, env: { WASLA_TOOLS_ENV: 'development', NODE_ENV: 'production' }, expect: /contradicts NODE_ENV=production/ },
  { entry: plane, env: { WASLA_TOOLS_ENV: 'staging' }, expect: /must be "production" or "development"/ },
  // Since main 616b87fd the production entry point builds the evidence store
  // before the plane, so with nothing configured that is the first refusal.
  { entry: plane, env: { WASLA_TOOLS_ENV: 'production' }, expect: /WASLA_EVIDENCE_STATE_DIR is not set/ },
  // With the store explicitly off (this smoke only, in CI) the next refusal
  // is the missing Core identity verifier.
  { entry: plane, env: { WASLA_TOOLS_ENV: 'production', WASLA_EVIDENCE_STORE: 'off' }, expect: /production requires a Core identity verifier/ },
  { entry: runner, env: { RUNNER_COMMANDS_FILE: join(root, 'package.json') }, expect: /WASLA_TOOLS_ENV is required/ },
  { entry: runner, env: { RUNNER_COMMANDS_FILE: join(root, 'package.json'), WASLA_TOOLS_ENV: 'development', RUNNER_PRODUCTION: '1' }, expect: /contradicts RUNNER_PRODUCTION=1/ },
  // Production runners serve plain HTTP with a bearer token: loopback bind only.
  { entry: runner, env: { RUNNER_COMMANDS_FILE: join(root, 'package.json'), WASLA_TOOLS_ENV: 'production', RUNNER_HOST: '0.0.0.0' }, expect: /RUNNER_HOST 0\.0\.0\.0 is not loopback/ },
  { entry: vmRunner, env: { WASLA_TOOLS_ENV: 'production', RUNNER_HOST: '0.0.0.0' }, expect: /RUNNER_HOST 0\.0\.0\.0 is not loopback/ },
];

let failed = 0;
for (const c of cases) {
  const r = spawnSync(process.execPath, [c.entry], { env: { ...base, ...c.env }, encoding: 'utf8', timeout: 10_000 });
  const ok = r.status !== 0 && r.status !== null && c.expect.test(r.stderr);
  const label = `${c.entry.slice(root.length + 1)} ${JSON.stringify(c.env)}`;
  if (ok) console.log(`ok   ${label}`);
  else {
    failed++;
    console.error(`FAIL ${label}: status=${r.status} signal=${r.signal}\n${r.stderr}`);
  }
}
if (failed) process.exit(1);
console.log(`posture smoke passed: ${cases.length} refusals`);
