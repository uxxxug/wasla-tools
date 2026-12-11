#!/usr/bin/env node
/**
 * Licence gate for the Tool Plane's own dependency tree.
 *
 * Reads every installed package recorded in package-lock.json (the exact tree
 * `npm ci` installs, dev and optional included) and fails when a package
 * declares no licence, or a licence outside the reviewed allow-list. An SPDX
 * expression passes only if it can be satisfied entirely from the allow-list:
 * `A OR B` needs one allowed side, `A AND B` needs both. Unknown is a failure,
 * not a warning — the same fail-closed rule the policy applies to tools.
 *
 * The allow-list mirrors PERMISSIVE in src/policy.ts; it is duplicated here on
 * purpose so this script runs before anything is compiled.
 *
 * Usage: node scripts/check-licenses.mjs [path/to/package-lock.json]
 */

import { readFileSync } from 'node:fs';

export const ALLOWED = new Set([
  'MIT',
  'Apache-2.0',
  'BSD-2-Clause',
  'BSD-3-Clause',
  'ISC',
  'MPL-2.0',
  '0BSD',
  'Unlicense',
  'BlueOak-1.0.0',
  'CC0-1.0',
  'Python-2.0',
]);

/** Tokenises and evaluates an SPDX licence expression against ALLOWED. */
export function satisfiable(expression) {
  if (typeof expression !== 'string' || expression.trim() === '') return false;
  const tokens = expression.replace(/\(/g, ' ( ').replace(/\)/g, ' ) ').trim().split(/\s+/);
  let pos = 0;
  const peek = () => tokens[pos];
  const take = () => tokens[pos++];
  function primary() {
    const token = take();
    if (token === undefined) throw new Error('unexpected end of expression');
    if (token === '(') {
      const value = or();
      if (take() !== ')') throw new Error('unbalanced parenthesis');
      return value;
    }
    if (token === ')' || /^(AND|OR|WITH)$/i.test(token)) throw new Error(`unexpected ${token}`);
    // `X WITH exception` grants at least what X grants; an exception never narrows.
    if (peek() && /^WITH$/i.test(peek())) {
      take();
      if (take() === undefined) throw new Error('WITH needs an exception id');
    }
    return ALLOWED.has(token.replace(/\+$/, ''));
  }
  function and() {
    let value = primary();
    while (peek() && /^AND$/i.test(peek())) {
      take();
      value = primary() && value;
    }
    return value;
  }
  function or() {
    let value = and();
    while (peek() && /^OR$/i.test(peek())) {
      take();
      value = and() || value;
    }
    return value;
  }
  try {
    const value = or();
    return pos === tokens.length ? value : false;
  } catch {
    return false;
  }
}

/** Returns one problem string per package that fails the gate. */
export function licenceProblems(lock) {
  if (!lock || typeof lock !== 'object' || !lock.packages || typeof lock.packages !== 'object') {
    return ['package-lock.json has no "packages" map (lockfileVersion >= 2 required)'];
  }
  const problems = [];
  for (const [path, meta] of Object.entries(lock.packages)) {
    if (path === '') continue; // the root project itself (private, unpublished)
    if (meta && meta.link) continue; // workspace link: checked as its own entry
    const licence = meta?.license;
    const text = typeof licence === 'string' ? licence : licence && typeof licence.type === 'string' ? licence.type : undefined;
    if (!text) problems.push(`${path}${meta?.version ? `@${meta.version}` : ''}: no licence declared`);
    else if (!satisfiable(text)) problems.push(`${path}@${meta.version}: licence "${text}" is not on the reviewed allow-list`);
  }
  return problems;
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const file = process.argv[2] ?? 'package-lock.json';
  const lock = JSON.parse(readFileSync(file, 'utf8'));
  const problems = licenceProblems(lock);
  const count = Object.keys(lock.packages ?? {}).filter((p) => p !== '').length;
  if (problems.length > 0) {
    console.error(`licence gate: ${problems.length} of ${count} package(s) failed`);
    for (const problem of problems) console.error(`  - ${problem}`);
    process.exit(1);
  }
  console.log(`licence gate: ${count} package(s), all on the reviewed allow-list`);
}
