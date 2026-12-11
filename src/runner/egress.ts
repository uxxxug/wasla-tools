/**
 * Enforced egress allowlist for sandboxed runs.
 *
 * A sandboxed tool always gets a fresh network namespace with nothing but
 * loopback, so by default it has no network at all. A tool whose profile is
 * `egress-allowlist` gets exactly one way out: an HTTP CONNECT proxy that the
 * RUNNER (outside the sandbox) serves on a Unix socket bound into the
 * sandbox. Inside, a byte relay listens on `127.0.0.1:3128` and forwards to
 * that socket; `HTTPS_PROXY`/`HTTP_PROXY` point at it. The relay is not a
 * trust boundary — the tool can reach the socket directly — the proxy is:
 *
 *  - only `CONNECT host:port` is served (TLS tunnels); anything else is 405;
 *  - `host:port` must equal an allowlist entry (exact host, default port 443);
 *  - the host is resolved by the runner and EVERY resolved address must be
 *    public (no loopback, RFC 1918, link-local/metadata, CGNAT, ULA,
 *    multicast, unspecified), so an allowlisted name cannot be pointed at the
 *    runner's own network; the connection goes to the vetted address, not to
 *    a second lookup;
 *  - connections, bytes and tunnel lifetime are bounded;
 *  - every decision is logged and returned as execution evidence.
 */

import { lookup as dnsLookup } from 'node:dns/promises';
import { isIP, createConnection, createServer, type Server, type Socket } from 'node:net';

export interface EgressRule {
  host: string;
  port: number;
}

export interface EgressEvent {
  at: string;
  host: string;
  port: number;
  decision: 'allowed' | 'denied';
  reason: string;
  address?: string;
  bytesUp?: number;
  bytesDown?: number;
}

const HOST_RE = /^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$/;

/** Parses allowlist entries (`host`, `host:port`, `https://host[:port][/...]`). Throws on anything else, including wildcards. */
export function parseAllowlist(entries: string[]): EgressRule[] {
  return entries.map((raw) => {
    if (typeof raw !== 'string') throw new Error('allowlist entries must be strings');
    let text = raw.trim().toLowerCase();
    let defaultPort = 443;
    const scheme = /^([a-z]+):\/\//.exec(text);
    if (scheme) {
      if (scheme[1] !== 'https') throw new Error(`egress entry ${raw}: only https destinations can be allowlisted`);
      text = text.slice(scheme[0].length).split('/')[0]!;
      defaultPort = 443;
    }
    const m = /^([^:]+)(?::(\d{1,5}))?$/.exec(text);
    if (!m) throw new Error(`egress entry ${raw} is not host[:port]`);
    const host = m[1]!;
    const port = m[2] ? Number(m[2]) : defaultPort;
    if (!HOST_RE.test(host) || isIP(host)) throw new Error(`egress entry ${raw}: host must be a DNS name (no wildcard, no IP literal)`);
    if (port < 1 || port > 65535) throw new Error(`egress entry ${raw}: port out of range`);
    return { host, port };
  });
}

function v4ToInt(ip: string): number {
  return ip.split('.').reduce((acc, part) => (acc << 8) + Number(part), 0) >>> 0;
}

const V4_BLOCKED: Array<[string, number]> = [
  ['0.0.0.0', 8],
  ['10.0.0.0', 8],
  ['100.64.0.0', 10],
  ['127.0.0.0', 8],
  ['169.254.0.0', 16],
  ['172.16.0.0', 12],
  ['192.0.0.0', 24],
  ['192.0.2.0', 24],
  ['192.168.0.0', 16],
  ['198.18.0.0', 15],
  ['198.51.100.0', 24],
  ['203.0.113.0', 24],
  ['224.0.0.0', 4],
  ['240.0.0.0', 4],
];

/** True for addresses a tool must never reach through the proxy. */
export function isNonPublicAddress(ip: string): boolean {
  const family = isIP(ip);
  if (family === 4) {
    const n = v4ToInt(ip);
    return V4_BLOCKED.some(([base, bits]) => (n >>> (32 - bits)) === (v4ToInt(base) >>> (32 - bits)));
  }
  if (family === 6) {
    const lower = ip.toLowerCase();
    if (lower === '::' || lower === '::1') return true;
    const mapped = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/.exec(lower);
    if (mapped) return isNonPublicAddress(mapped[1]!);
    const first = parseInt(lower.split(':')[0] || '0', 16);
    if ((first & 0xfe00) === 0xfc00) return true; // fc00::/7 ULA
    if ((first & 0xffc0) === 0xfe80) return true; // fe80::/10 link-local
    if ((first & 0xff00) === 0xff00) return true; // multicast
    if (lower.startsWith('64:ff9b:') || lower.startsWith('2001:db8:')) return true;
    return false;
  }
  return true;
}

export interface EgressProxyOptions {
  socketPath: string;
  allow: EgressRule[];
  /** Tests only: permit loopback/private destinations. Refused by the runner in production. */
  allowNonPublic?: boolean;
  lookup?: (host: string) => Promise<string[]>;
  maxConnections?: number;
  /** Per-tunnel byte cap (both directions together). */
  maxBytesPerTunnel?: number;
  connectTimeoutMs?: number;
  now?: () => Date;
}

export interface EgressProxy {
  log: EgressEvent[];
  close(): Promise<void>;
}

async function defaultLookup(host: string): Promise<string[]> {
  const res = await dnsLookup(host, { all: true, verbatim: true });
  return res.map((r) => r.address);
}

export async function startEgressProxy(options: EgressProxyOptions): Promise<EgressProxy> {
  const log: EgressEvent[] = [];
  const sockets = new Set<Socket>();
  const now = options.now ?? (() => new Date());
  const lookup = options.lookup ?? defaultLookup;
  const maxConnections = options.maxConnections ?? 64;
  const maxBytes = options.maxBytesPerTunnel ?? 64 * 1024 * 1024;
  const connectTimeoutMs = options.connectTimeoutMs ?? 10_000;
  let accepted = 0;

  const deny = (client: Socket, status: string, host: string, port: number, reason: string): void => {
    log.push({ at: now().toISOString(), host, port, decision: 'denied', reason });
    client.end(`HTTP/1.1 ${status}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n`);
  };

  const server: Server = createServer((client) => {
    sockets.add(client);
    client.on('close', () => sockets.delete(client));
    client.on('error', () => client.destroy());
    let head = Buffer.alloc(0);
    const onData = (chunk: Buffer): void => {
      head = Buffer.concat([head, chunk]);
      const end = head.indexOf('\r\n\r\n');
      if (end === -1) {
        if (head.length > 8192) {
          client.off('data', onData);
          deny(client, '431 Request Header Fields Too Large', '', 0, 'request head too large');
        }
        return;
      }
      client.off('data', onData);
      client.pause();
      const rest = head.subarray(end + 4);
      const line = head.subarray(0, head.indexOf('\r\n')).toString('latin1');
      void handle(client, line, rest);
    };
    client.on('data', onData);
  });

  async function handle(client: Socket, line: string, rest: Buffer): Promise<void> {
    const m = /^CONNECT ([^\s:]+):(\d{1,5}) HTTP\/1\.[01]$/.exec(line);
    if (!m) return deny(client, '405 Method Not Allowed', '', 0, `only CONNECT is proxied (${line.split(' ')[0]?.slice(0, 16) ?? ''})`);
    const host = m[1]!.toLowerCase();
    const port = Number(m[2]);
    if (accepted >= maxConnections) return deny(client, '429 Too Many Requests', host, port, `connection cap ${maxConnections} reached`);
    if (!options.allow.some((rule) => rule.host === host && rule.port === port)) {
      return deny(client, '403 Forbidden', host, port, 'destination not on the allowlist');
    }
    let addresses: string[];
    try {
      addresses = await lookup(host);
    } catch {
      return deny(client, '502 Bad Gateway', host, port, 'name did not resolve');
    }
    if (addresses.length === 0) return deny(client, '502 Bad Gateway', host, port, 'name did not resolve');
    if (!options.allowNonPublic && addresses.some(isNonPublicAddress)) {
      return deny(client, '403 Forbidden', host, port, `resolves to a non-public address (${addresses.filter(isNonPublicAddress).join(', ')})`);
    }
    accepted += 1;
    const address = addresses[0]!;
    const event: EgressEvent = { at: now().toISOString(), host, port, decision: 'allowed', reason: 'allowlisted', address, bytesUp: 0, bytesDown: 0 };
    const upstream = createConnection({ host: address, port, timeout: connectTimeoutMs });
    sockets.add(upstream);
    upstream.on('close', () => sockets.delete(upstream));
    const fail = (reason: string): void => {
      log.push({ ...event, decision: 'denied', reason });
      client.end('HTTP/1.1 502 Bad Gateway\r\ncontent-length: 0\r\nconnection: close\r\n\r\n');
      upstream.destroy();
    };
    upstream.once('timeout', () => fail('upstream connect timeout'));
    upstream.once('error', () => fail('upstream connect failed'));
    upstream.once('connect', () => {
      upstream.removeAllListeners('timeout');
      upstream.removeAllListeners('error');
      upstream.setTimeout(0);
      log.push(event);
      const total = (): number => (event.bytesUp ?? 0) + (event.bytesDown ?? 0);
      const cap = (): void => {
        if (total() > maxBytes) {
          event.reason = `allowlisted; tunnel closed at byte cap ${maxBytes}`;
          client.destroy();
          upstream.destroy();
        }
      };
      upstream.on('error', () => client.destroy());
      client.on('error', () => upstream.destroy());
      client.on('close', () => upstream.destroy());
      upstream.on('close', () => client.destroy());
      client.on('data', (chunk: Buffer) => {
        event.bytesUp = (event.bytesUp ?? 0) + chunk.length;
        cap();
      });
      upstream.on('data', (chunk: Buffer) => {
        event.bytesDown = (event.bytesDown ?? 0) + chunk.length;
        cap();
      });
      client.write('HTTP/1.1 200 Connection Established\r\n\r\n');
      if (rest.length) {
        event.bytesUp = (event.bytesUp ?? 0) + rest.length;
        upstream.write(rest);
      }
      client.pipe(upstream);
      upstream.pipe(client);
      client.resume();
    });
  }

  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(options.socketPath, () => resolve());
  });

  return {
    log,
    close: () =>
      new Promise<void>((resolve) => {
        for (const s of sockets) s.destroy();
        server.close(() => resolve());
      }),
  };
}

/** Port the in-sandbox relay listens on. */
export const RELAY_PORT = 3128;

/**
 * In-sandbox relay (CommonJS, run by the runner's own Node binary inside the
 * sandbox): `relay.cjs <socket> <port> -- <argv...>`. It listens on loopback,
 * forwards bytes to the proxy socket, starts the tool once listening, and
 * exits with the tool's status.
 */
export const RELAY_SOURCE = `'use strict';
const net = require('net');
const { spawn } = require('child_process');
const os = require('os');
const args = process.argv.slice(2);
const sep = args.indexOf('--');
const [sock, port] = args.slice(0, sep);
const cmd = args.slice(sep + 1);
const srv = net.createServer((c) => {
  const u = net.connect(sock);
  c.pipe(u); u.pipe(c);
  c.on('error', () => u.destroy()); u.on('error', () => c.destroy());
  c.on('close', () => u.destroy()); u.on('close', () => c.destroy());
});
srv.listen(Number(port), '127.0.0.1', () => {
  const child = spawn(cmd[0], cmd.slice(1), { stdio: 'inherit' });
  child.on('error', () => process.exit(127));
  child.on('exit', (code, signal) => {
    process.exit(code === null ? 128 + (os.constants.signals[signal] || 9) : code);
  });
});
`;
