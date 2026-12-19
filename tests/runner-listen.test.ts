/**
 * Runner listen address (Tools #40/#43 follow-up).
 *
 * Both runners serve plain HTTP and accept `Authorization: Bearer <token>`.
 * #43 made the CLIENT refuse an http:// runner URL that is not loopback in
 * production; the SERVERS still bound whatever `RUNNER_HOST` said
 * (`0.0.0.0`, a LAN address) in production, where the token would arrive in
 * clear text from another host. Production now binds loopback only; a
 * cross-host runner sits behind a TLS terminator on its own host.
 */
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { runnerListenAddress } from '../src/runner/http.js';
import { runnerFromEnv } from '../src/runner/main.js';
import { vmRunnerFromEnv } from '../src/runner/vm/main.js';

const LOOPBACK = ['127.0.0.1', '127.0.0.2', '127.255.255.254', '::1', '[::1]', 'localhost', 'LOCALHOST'];
const EXPOSED = ['0.0.0.0', '::', '[::]', '10.0.0.5', '192.168.1.10', '::ffff:127.0.0.1', '127.0.0.1.evil.example', 'localhost.evil.example', 'runner.internal', ''];

describe('runnerListenAddress', () => {
  it('defaults to 127.0.0.1 and the given port, in both postures', () => {
    expect(runnerListenAddress({}, 9100, true)).toEqual({ host: '127.0.0.1', port: 9100 });
    expect(runnerListenAddress({}, 9200, false)).toEqual({ host: '127.0.0.1', port: 9200 });
  });

  for (const host of LOOPBACK) {
    it(`production accepts loopback RUNNER_HOST=${host}`, () => {
      // Brackets are URL syntax, not part of the address server.listen() takes.
      expect(runnerListenAddress({ RUNNER_HOST: host }, 9100, true).host).toBe(host.replace(/^\[|\]$/g, ''));
    });
  }

  for (const host of EXPOSED) {
    it(`production refuses non-loopback RUNNER_HOST=${JSON.stringify(host)}`, () => {
      expect(() => runnerListenAddress({ RUNNER_HOST: host }, 9100, true)).toThrow(/RUNNER_HOST .* is not loopback/);
    });
  }

  it('development may bind another host (unchanged)', () => {
    expect(runnerListenAddress({ RUNNER_HOST: '0.0.0.0' }, 9100, false).host).toBe('0.0.0.0');
  });

  it('refuses a port that is not an integer in 0..65535', () => {
    for (const port of ['x', '-1', '65536', '1.5', ' ']) {
      expect(() => runnerListenAddress({ RUNNER_PORT: port }, 9100, false)).toThrow(/RUNNER_PORT/);
    }
    expect(runnerListenAddress({ RUNNER_PORT: '0' }, 9100, true).port).toBe(0);
  });
});

describe('entry points refuse a non-loopback bind in production before anything else', () => {
  it('runner (sandbox tiers)', () => {
    const dir = mkdtempSync(join(tmpdir(), 'wasla-listen-'));
    const file = join(dir, 'commands.json');
    writeFileSync(file, JSON.stringify({ 'acme/echo': { artifactPath: '/tmp/y.js', interpreter: process.execPath } }));
    expect(() => runnerFromEnv({ WASLA_TOOLS_ENV: 'production', RUNNER_TOKEN: 'x'.repeat(20), RUNNER_COMMANDS_FILE: file, RUNNER_HOST: '0.0.0.0' })).toThrow(/RUNNER_HOST 0\.0\.0\.0 is not loopback/);
  });

  it('vm runner (critical tier)', () => {
    expect(() => vmRunnerFromEnv({ WASLA_TOOLS_ENV: 'production', RUNNER_TOKEN: 'x'.repeat(20), RUNNER_HOST: '0.0.0.0' })).toThrow(/RUNNER_HOST 0\.0\.0\.0 is not loopback/);
  });
});
