/**
 * The runner bearer token never crosses the network in clear text in
 * production: RUNNER_URL (control plane -> runner) and RUNNER_VM_URL
 * (runner -> VM runner host) must be https unless the host is loopback.
 */
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { runnerUrlTransportGap } from '../src/runner/client.js';
import { runnerFromEnv } from '../src/runner/main.js';
import { createToolPlane } from '../src/server.js';
import { ADMIN, start } from './control-harness.js';

describe('runnerUrlTransportGap', () => {
  it.each([
    'https://runner.internal:8096',
    'https://10.0.0.5',
    'http://127.0.0.1:8096',
    'http://127.10.0.1:8096',
    'http://localhost:8096',
    'http://[::1]:8096',
  ])('accepts %s', (url) => {
    expect(runnerUrlTransportGap(url)).toBeNull();
  });

  it.each([
    ['http://10.0.0.5:8096', /must be https unless the host is loopback/],
    ['http://runner.internal', /must be https unless the host is loopback/],
    ['http://127.0.0.1.evil.example', /must be https unless the host is loopback/],
    ['http://localhost.evil.example', /must be https unless the host is loopback/],
    ['http://0.0.0.0:8096', /must be https unless the host is loopback/],
    ['ftp://127.0.0.1', /must be http\(s\)/],
    ['https://user:pw@runner.internal', /must not embed credentials/],
    ['not a url', /not a valid URL/],
  ])('refuses %s', (url, why) => {
    expect(runnerUrlTransportGap(url)).toMatch(why);
  });
});

const dir = () => mkdtempSync(join(tmpdir(), 'plane-'));

describe('control plane start (RUNNER_URL)', () => {
  it('refuses a plain-http non-loopback runner in production, accepts https and loopback', async () => {
    const { coreIdentity, toolAccess } = (await start()).plane.options as Required<Parameters<typeof createToolPlane>[0]>;
    const base = { adminToken: ADMIN, production: true, coreIdentity, toolAccess, evidenceStoreOptOut: true, runnerToken: 'r'.repeat(20) };
    expect(() => createToolPlane({ ...base, stateDir: dir(), runnerUrl: 'http://10.0.0.5:8096' })).toThrow(/production: RUNNER_URL must be https/);
    expect(() => createToolPlane({ ...base, stateDir: dir(), runnerUrl: 'https://runner.internal:8096' })).not.toThrow();
    expect(() => createToolPlane({ ...base, stateDir: dir(), runnerUrl: 'http://127.0.0.1:8096' })).not.toThrow();
  });

  it('development keeps accepting plain http (no change outside production)', () => {
    expect(() => createToolPlane({ adminToken: ADMIN, production: false, runnerUrl: 'http://10.0.0.5:8096' })).not.toThrow();
  });
});

describe('runner start (RUNNER_VM_URL)', () => {
  const file = (() => {
    const d = mkdtempSync(join(tmpdir(), 'wasla-url-'));
    const f = join(d, 'commands.json');
    writeFileSync(f, '{}');
    return f;
  })();
  const base = { RUNNER_TOKEN: 'x'.repeat(20), RUNNER_COMMANDS_FILE: file };

  it('refuses a plain-http non-loopback VM runner in production before probing the sandbox', () => {
    expect(() => runnerFromEnv({ ...base, WASLA_TOOLS_ENV: 'production', RUNNER_VM_URL: 'http://10.0.0.7:8097' })).toThrow(/production: RUNNER_VM_URL must be https/);
  });

  it('does not refuse the VM URL in development', () => {
    let error: unknown;
    try {
      runnerFromEnv({ ...base, WASLA_TOOLS_ENV: 'development', RUNNER_ALLOW_UNISOLATED: '1', RUNNER_VM_URL: 'http://10.0.0.7:8097' });
    } catch (e) {
      error = e;
    }
    expect(String(error ?? '')).not.toMatch(/RUNNER_VM_URL/);
  });
});
