/**
 * The licence gate (scripts/check-licenses.mjs) is exercised as CI runs it: a
 * child `node` process over a lockfile. A gate that cannot fail is not a gate,
 * so the failing cases matter as much as the passing one.
 */

import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, describe, expect, it } from 'vitest';

const SCRIPT = join(import.meta.dirname, '..', 'scripts', 'check-licenses.mjs');
const dir = mkdtempSync(join(tmpdir(), 'wasla-licences-'));
afterAll(() => rmSync(dir, { recursive: true, force: true }));

function gate(packages: Record<string, unknown>): { status: number | null; out: string } {
  const file = join(dir, `lock-${Math.random().toString(36).slice(2)}.json`);
  writeFileSync(file, JSON.stringify({ name: 'x', lockfileVersion: 3, packages: { '': { name: 'x' }, ...packages } }));
  const result = spawnSync(process.execPath, [SCRIPT, file], { encoding: 'utf8' });
  return { status: result.status, out: `${result.stdout}${result.stderr}` };
}

describe('licence gate', () => {
  it('passes the repository lockfile', () => {
    const result = spawnSync(process.execPath, [SCRIPT, join(import.meta.dirname, '..', 'package-lock.json')], { encoding: 'utf8' });
    expect(result.status, result.stderr).toBe(0);
    expect(result.stdout).toMatch(/all on the reviewed allow-list/);
  });

  it('passes permissive licences and satisfiable expressions', () => {
    const r = gate({
      'node_modules/a': { version: '1.0.0', license: 'MIT' },
      'node_modules/b': { version: '1.0.0', license: '(MIT OR GPL-3.0)' },
      'node_modules/c': { version: '1.0.0', license: 'Apache-2.0 WITH LLVM-exception' },
      'node_modules/d': { version: '1.0.0', license: { type: 'ISC' } },
    });
    expect(r.status, r.out).toBe(0);
  });

  it.each([
    ['copyleft', { license: 'GPL-3.0' }, /GPL-3.0/],
    ['network copyleft', { license: 'AGPL-3.0-only' }, /AGPL/],
    ['AND with a copyleft side', { license: 'MIT AND GPL-2.0' }, /not on the reviewed allow-list/],
    ['no licence', {}, /no licence declared/],
    ['non-SPDX text', { license: 'SEE LICENSE IN LICENSE.md' }, /not on the reviewed allow-list/],
    ['malformed expression', { license: '(MIT OR' }, /not on the reviewed allow-list/],
  ])('fails on %s', (_name, meta, pattern) => {
    const r = gate({ 'node_modules/ok': { version: '1.0.0', license: 'MIT' }, 'node_modules/bad': { version: '2.0.0', ...meta } });
    expect(r.status).toBe(1);
    expect(r.out).toMatch(pattern);
    expect(r.out).toMatch(/node_modules\/bad/);
    expect(r.out).not.toMatch(/node_modules\/ok/);
  });

  it('fails closed on a lockfile without a packages map', () => {
    const file = join(dir, 'v1.json');
    writeFileSync(file, JSON.stringify({ lockfileVersion: 1, dependencies: {} }));
    const r = spawnSync(process.execPath, [SCRIPT, file], { encoding: 'utf8' });
    expect(r.status).toBe(1);
    expect(r.stderr).toMatch(/lockfileVersion >= 2/);
  });
});
