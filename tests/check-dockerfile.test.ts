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

const workflow = readFileSync(join(root, '.github', 'workflows', 'ci.yml'), 'utf8');

function gate(file: string, dockerignore = ignore, ci = workflow) {
  const dir = mkdtempSync(join(tmpdir(), 'dockerfile-'));
  writeFileSync(join(dir, 'Dockerfile'), file);
  writeFileSync(join(dir, '.dockerignore'), dockerignore);
  writeFileSync(join(dir, 'ci.yml'), ci);
  return spawnSync(process.execPath, [SCRIPT, join(dir, 'Dockerfile'), join(dir, '.dockerignore'), join(dir, 'ci.yml')], { encoding: 'utf8' });
}

describe('dockerfile gate', () => {
  it('passes the repository Dockerfile', () => {
    const r = spawnSync(process.execPath, [SCRIPT], { encoding: 'utf8' });
    expect(r.stderr).toBe('');
    expect(r.status).toBe(0);
    expect(r.stdout).toMatch(/final USER 65532:65532/);
  });

  const mutations: Array<[string, (f: string) => string, RegExp]> = [
    ['unpinned base', (f) => f.replace(/(node:[0-9.]+-trixie-slim)@sha256:[0-9a-f]{64}/, '$1'), /not pinned by digest/],
    ['runtime on another Node major than the build', (f) => f.replace('distroless/nodejs26-debian13', 'distroless/nodejs22-debian12'), /different Node majors: 26, 22/],
    ['image on another Node major than CI', (f) => f.replace(/node:26[0-9.]*-trixie-slim/, 'node:22-bookworm-slim').replace('distroless/nodejs26-debian13', 'distroless/nodejs22-debian12'), /CI runs Node 26\.15\.0 but the image ships Node 22/],
    ['a base that is not a Node image', (f) => f.replace(/FROM node:[^\s]+ AS build/, 'FROM debian:13@sha256:' + '0'.repeat(64) + ' AS build'), /not a Node image/],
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

  it('the repository image and every CI job use the same Node major (26, the platform target)', () => {
    const r = spawnSync(process.execPath, [SCRIPT], { encoding: 'utf8' });
    expect(r.stdout).toMatch(/Node 26 \(CI 26\.15\.0\)/);
  });

  it('refuses a CI job on another Node major than the image', () => {
    const r = gate(dockerfile, ignore, workflow.replace('node-version: "26.15.0"', 'node-version: "22"'));
    expect(r.status).toBe(1);
    expect(r.stderr).toMatch(/CI runs Node 22 but the image ships Node 26/);
    expect(gate(dockerfile, ignore, 'jobs: {}\n').stderr).toMatch(/sets no node-version/);
  });

  it('refuses a build context that is not deny-by-default or re-includes secrets', () => {
    expect(gate(dockerfile, 'node_modules\n').stderr).toMatch(/must start with "\*\*"/);
    expect(gate(dockerfile, `${ignore}!.env\n`).stderr).toMatch(/must not re-include !\.env/);
    expect(gate(dockerfile, `${ignore}!evidence/**\n`).stderr).toMatch(/must not re-include/);
  });
});
