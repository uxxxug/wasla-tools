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
 * | `RUNNER_PORT` / `RUNNER_HOST` | listen address; default `127.0.0.1:9100` |
 * | `RUNNER_SECRET_<NAME>` | secret value injected only into tools whose profile names `<NAME>` |
 * | `RUNNER_ALLOW_UNISOLATED=1` | development only: fall back to the unsandboxed local runner; refused when `NODE_ENV=production` |
 *
 * It refuses to start when the sandbox is unavailable (fail closed), so a
 * production runner can never silently degrade to host execution.
 */

import { readFileSync } from 'node:fs';
import { createRunnerServer } from './http.js';
import { createLocalRunner, type RunnerCommand } from './local.js';
import { createSandboxRunner, sandboxAvailable } from './sandbox.js';

export function runnerFromEnv(env: NodeJS.ProcessEnv = process.env) {
  const token = env.RUNNER_TOKEN ?? '';
  const file = env.RUNNER_COMMANDS_FILE;
  if (!file) throw new Error('RUNNER_COMMANDS_FILE is required');
  const commands = JSON.parse(readFileSync(file, 'utf8')) as Record<string, RunnerCommand>;
  const secrets: Record<string, string> = {};
  for (const [key, value] of Object.entries(env)) {
    if (key.startsWith('RUNNER_SECRET_') && value !== undefined) secrets[key.slice('RUNNER_SECRET_'.length)] = value;
  }
  let mode: 'sandbox' | 'unisolated';
  let executor;
  if (sandboxAvailable()) {
    executor = createSandboxRunner({ commands, secrets });
    mode = 'sandbox';
  } else if (env.RUNNER_ALLOW_UNISOLATED === '1' && env.NODE_ENV !== 'production') {
    executor = createLocalRunner({ commands });
    mode = 'unisolated';
  } else {
    throw new Error('sandbox (bwrap/prlimit/taskset) unavailable; refusing to start an unisolated runner');
  }
  const { server } = createRunnerServer({ token, executor });
  return { server, mode };
}

const isMain = process.argv[1]?.endsWith('runner/main.js') || process.argv[1]?.endsWith('runner/main.ts');
if (isMain) {
  const { server, mode } = runnerFromEnv();
  const port = Number(process.env.RUNNER_PORT ?? 9100);
  const host = process.env.RUNNER_HOST ?? '127.0.0.1';
  server.listen(port, host, () => {
    process.stdout.write(`${JSON.stringify({ msg: 'runner listening', host, port, mode })}\n`);
  });
}
