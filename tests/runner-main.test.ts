import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { runnerFromEnv } from '../src/runner/main.js';
import { sandboxAvailable } from '../src/runner/sandbox.js';

function commandsFile(table: unknown): string {
  const dir = mkdtempSync(join(tmpdir(), 'wasla-main-'));
  const file = join(dir, 'commands.json');
  writeFileSync(file, JSON.stringify(table));
  return file;
}

describe('runner entry point', () => {
  it('requires a command table', () => {
    expect(() => runnerFromEnv({ RUNNER_TOKEN: 'x'.repeat(20) })).toThrow(/RUNNER_COMMANDS_FILE is required/);
  });

  it('rejects a legacy free-form command table at startup', () => {
    const file = commandsFile({ 'acme/echo': { command: ['node', '/tmp/x.js'], artifactPath: '/tmp/y.js' } });
    expect(() => runnerFromEnv({ WASLA_TOOLS_ENV: 'development', RUNNER_TOKEN: 'x'.repeat(20), RUNNER_COMMANDS_FILE: file })).toThrow(/free-form "command"/);
  });

  it('refuses a short token', () => {
    const file = commandsFile({ 'acme/echo': { artifactPath: '/tmp/y.js', interpreter: process.execPath } });
    expect(() => runnerFromEnv({ RUNNER_TOKEN: 'short', RUNNER_COMMANDS_FILE: file, RUNNER_ALLOW_UNISOLATED: '1' })).toThrow(/token/);
  });

  it.runIf(sandboxAvailable())('starts in sandbox mode when bubblewrap is present', () => {
    const file = commandsFile({ 'acme/echo': { artifactPath: '/tmp/y.js', interpreter: process.execPath } });
    const { mode } = runnerFromEnv({ WASLA_TOOLS_ENV: 'development', RUNNER_TOKEN: 'x'.repeat(20), RUNNER_COMMANDS_FILE: file });
    expect(mode).toBe('sandbox');
  });

  it('refuses to start when the posture is missing, contradictory or invalid', () => {
    // Before: no NODE_ENV meant the development posture, silently.
    const file = commandsFile({ 'acme/echo': { artifactPath: '/tmp/y.js', interpreter: process.execPath } });
    const base = { RUNNER_TOKEN: 'x'.repeat(20), RUNNER_COMMANDS_FILE: file, RUNNER_ALLOW_UNISOLATED: '1' };
    expect(() => runnerFromEnv(base)).toThrow(/WASLA_TOOLS_ENV is required/);
    expect(() => runnerFromEnv({ ...base, NODE_ENV: 'development' })).toThrow(/WASLA_TOOLS_ENV is required/);
    expect(() => runnerFromEnv({ ...base, WASLA_TOOLS_ENV: 'development', NODE_ENV: 'production' })).toThrow(/contradicts NODE_ENV=production/);
    expect(() => runnerFromEnv({ ...base, WASLA_TOOLS_ENV: 'development', RUNNER_PRODUCTION: '1' })).toThrow(/contradicts RUNNER_PRODUCTION=1/);
    expect(() => runnerFromEnv({ ...base, WASLA_TOOLS_ENV: 'prod' })).toThrow(/must be "production" or "development"/);
    // Explicit production keeps the production refusals.
    expect(() => runnerFromEnv({ ...base, WASLA_TOOLS_ENV: 'production' })).toThrow(/refused in production/);
  });
});
