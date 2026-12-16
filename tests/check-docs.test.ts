/**
 * The doc gate (scripts/check-docs.mjs) run as CI runs it, against a copy of
 * the repository's docs so the failing cases can be staged. The risk register
 * once held two `T-5` rows (PR #20); the gate must refuse that.
 */

import { spawnSync } from 'node:child_process';
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, describe, expect, it } from 'vitest';

const ROOT = join(import.meta.dirname, '..');
const dirs: string[] = [];
afterAll(() => {
  for (const dir of dirs) rmSync(dir, { recursive: true, force: true });
});

/** Copies README, docs, src and the gate into a temp root, applies `edit` to the register, runs the gate there. */
function gate(edit: (register: string) => string = (r) => r): { status: number | null; out: string } {
  const dir = mkdtempSync(join(tmpdir(), 'wasla-docs-'));
  dirs.push(dir);
  for (const part of ['README.md', 'docs', 'src', 'scripts/check-docs.mjs']) cpSync(join(ROOT, part), join(dir, part), { recursive: true });
  const file = join(dir, 'docs', 'RISK_REGISTER.md');
  writeFileSync(file, edit(readFileSync(file, 'utf8')));
  const result = spawnSync(process.execPath, [join(dir, 'scripts', 'check-docs.mjs')], { encoding: 'utf8' });
  return { status: result.status, out: `${result.stdout}${result.stderr}` };
}

describe('doc gate: risk register', () => {
  it('passes the repository register and reports unique ids', () => {
    const r = gate();
    expect(r.status, r.out).toBe(0);
    expect(r.out).toMatch(/\d+ unique risk ids/);
  });

  it('refuses a duplicated risk id', () => {
    const r = gate((register) => register.replace('| T-12 |', '| T-5 |'));
    expect(r.status).toBe(1);
    expect(r.out).toMatch(/duplicate risk id T-5 \(first at line \d+\)/);
  });

  it('refuses a row without a status, and a malformed id', () => {
    const noStatus = gate((register) => register.replace(/^(\| T-9 \|(?:[^|]*\|){4})[^|]*\|$/m, '$1 |'));
    expect(noStatus.status).toBe(1);
    expect(noStatus.out).toMatch(/T-9 has no owner or no status/);
    const malformed = gate((register) => register.replace('| T-9 |', '| T-9a |'));
    expect(malformed.status).toBe(1);
    expect(malformed.out).toMatch(/malformed risk id "T-9a"/);
    // A row whose id does not start with `T-` is still a risk row and still checked.
    const otherPrefix = gate((register) => register.replace('| T-9 |', '| X-9 |'));
    expect(otherPrefix.status).toBe(1);
    expect(otherPrefix.out).toMatch(/malformed risk id "X-9"/);
  });
});
