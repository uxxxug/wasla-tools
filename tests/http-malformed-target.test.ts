/**
 * Regression: a malformed request target must be answered with 400, not
 * thrown out of the async request handler.
 *
 * Before the fix, `src/server.ts` parsed `new URL(req.url, …)` outside its
 * try block and `src/runner/http.ts` called `decodeURIComponent` on the
 * cancel path unguarded. Either throw became an unhandled promise rejection,
 * which terminates a Node process by default: one unauthenticated request
 * (`GET http://a:99999/ HTTP/1.1`) stopped the control plane, and one
 * authenticated request (`POST /v1/runs/%E0%A4%A/cancel`) stopped the runner
 * together with every run on it.
 */
import { connect, type AddressInfo } from 'node:net';
import type { Server } from 'node:http';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createToolPlane } from '../src/server.js';
import { createRunnerServer } from '../src/runner/http.js';
import type { Executor } from '../src/orchestrator.js';

const ADMIN = 'admin-token-0123456789abcdef';
const RUNNER = 'runner-token-0123456789';

const unhandled: unknown[] = [];
const onUnhandled = (reason: unknown): void => {
  unhandled.push(reason);
};

/** Sends one raw HTTP/1.1 request and returns the status line ('' if the socket closed without a reply). */
function raw(server: Server, head: string): Promise<string> {
  const { port } = server.address() as AddressInfo;
  return new Promise((resolve) => {
    let data = '';
    const socket = connect(port, '127.0.0.1', () => socket.write(head));
    socket.setEncoding('latin1');
    socket.on('data', (chunk: string) => {
      data += chunk;
      if (data.includes('\r\n')) socket.destroy();
    });
    socket.on('close', () => resolve(data.split('\r\n')[0] ?? ''));
    socket.on('error', () => resolve(data.split('\r\n')[0] ?? ''));
  });
}

const executor: Executor = {
  async execute() {
    return { ok: true, output: null, detail: 'completed', measuredDigest: '', durationMs: 0 };
  },
};

const plane = createToolPlane({ adminToken: ADMIN });
const runner = createRunnerServer({ token: RUNNER, executor });

beforeAll(async () => {
  process.on('unhandledRejection', onUnhandled);
  await new Promise<void>((resolve) => plane.server.listen(0, '127.0.0.1', resolve));
  await new Promise<void>((resolve) => runner.server.listen(0, '127.0.0.1', resolve));
});
afterAll(async () => {
  process.off('unhandledRejection', onUnhandled);
  await new Promise<void>((resolve) => plane.server.close(() => resolve()));
  await new Promise<void>((resolve) => runner.server.close(() => resolve()));
});

describe('malformed request targets', () => {
  it('control plane: answers 400 before authentication and keeps serving', async () => {
    for (const target of ['http://a:99999/', 'http://[/', 'http://a b/']) {
      const status = await raw(plane.server, `GET ${target} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n`);
      // Node's own parser may reject some targets first (400 from Node); none may go unanswered.
      expect(status, target).toMatch(/^HTTP\/1\.1 400 /);
    }
    expect(await raw(plane.server, 'GET /healthz HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n')).toMatch(/^HTTP\/1\.1 200 /);
    expect(unhandled).toEqual([]);
  });

  it('runner: answers 400 to a malformed escape in the cancel path and keeps serving', async () => {
    const status = await raw(
      runner.server,
      `POST /v1/runs/%E0%A4%A/cancel HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer ${RUNNER}\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}`,
    );
    expect(status).toMatch(/^HTTP\/1\.1 400 /);
    expect(await raw(runner.server, 'GET /healthz HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n')).toMatch(/^HTTP\/1\.1 200 /);
    expect(unhandled).toEqual([]);
  });
});
