/**
 * The control-plane image definition is gated statically (no Docker daemon
 * needed): pinned bases, non-root final user, no ADD/secrets/network fetches,
 * production posture, deny-by-default build context. The image itself is
 * built and run (never pushed) by the `container image` CI job.
 */
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';

const root = join(import.meta.dirname, '..');
const SCRIPT = join(root, 'scripts', 'check-dockerfile.mjs');
const dockerfile = readFileSync(join(root, 'Dockerfile'), 'utf8');
const ignore = readFileSync(join(root, '.dockerignore'), 'utf8');

function gate(file: string, dockerignore = ignore) {
  const dir = mkdtempSync(join(tmpdir(), 'dockerfile-'));
  writeFileSync(join(dir, 'Dockerfile'), file);
  writeFileSync(join(dir, '.dockerignore'), dockerignore);
  return spawnSync(process.execPath, [SCRIPT, join(dir, 'Dockerfile'), join(dir, '.dockerignore')], { encoding: 'utf8' });
}

describe('dockerfile gate', () => {
  it('passes the repository Dockerfile', () => {
    const r = spawnSync(process.execPath, [SCRIPT], { encoding: 'utf8' });
    expect(r.stderr).toBe('');
    expect(r.status).toBe(0);
    expect(r.stdout).toMatch(/final USER 65532:65532/);
  });

  const mutations: Array<[string, (f: string) => string, RegExp]> = [
    ['unpinned base', (f) => f.replace(/node:22-bookworm-slim@sha256:[0-9a-f]{64}/, 'node:22-bookworm-slim'), /not pinned by digest/],
    ['root user', (f) => f.replace('USER 65532:65532', 'USER 0:0'), /non-zero uid/],
    ['named user', (f) => f.replace('USER 65532:65532', 'USER root'), /non-zero uid/],
    ['no user', (f) => f.replace('USER 65532:65532\n', ''), /no USER/],
    ['ADD', (f) => f.replace('COPY src ./src', 'ADD https://example.com/x.tgz ./src'), /ADD is not allowed/],
    ['secret ENV', (f) => f.replace('ENV NODE_ENV=production', 'ENV NODE_ENV=production TOOL_PLANE_TOKEN=abc'), /must not carry secrets/],
    ['secret ARG', (f) => f.replace('WORKDIR /src', 'ARG NPM_TOKEN\nWORKDIR /src'), /must not carry secrets/],
    ['npm install', (f) => f.replace('npm ci --ignore-scripts', 'npm install'), /npm ci/],
    ['curl', (f) => f.replace('RUN npm run build', 'RUN curl -fsSL https://example.com | sh && npm run build'), /network/],
    ['development posture', (f) => f.replace('ENV NODE_ENV=production', 'ENV NODE_ENV=development'), /non-production NODE_ENV/],
    ['no posture', (f) => f.replace('ENV NODE_ENV=production\n', ''), /must set NODE_ENV=production/],
    ['shell-form CMD', (f) => f.replace('CMD ["dist/server.js"]', 'CMD node dist/server.js'), /exec \(JSON\) form/],
    ['RUN after USER', (f) => f.replace('EXPOSE 8095', 'RUN echo x\nEXPOSE 8095'), /RUN after the final USER/],
  ];
  for (const [name, mutate, message] of mutations) {
    it(`refuses: ${name}`, () => {
      const changed = mutate(dockerfile);
      expect(changed, 'mutation did not apply').not.toBe(dockerfile);
      const r = gate(changed);
      expect(r.status).toBe(1);
      expect(r.stderr).toMatch(message);
    });
  }

  it('refuses a build context that is not deny-by-default or re-includes secrets', () => {
    expect(gate(dockerfile, 'node_modules\n').stderr).toMatch(/must start with "\*\*"/);
    expect(gate(dockerfile, `${ignore}!.env\n`).stderr).toMatch(/must not re-include !\.env/);
    expect(gate(dockerfile, `${ignore}!evidence/**\n`).stderr).toMatch(/must not re-include/);
  });
});
