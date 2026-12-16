// Doc gate for the tool plane: every source module must be named in the
// architecture document, and every document must be reachable from the README.
// A new module that nobody documented fails here, in the same commit.
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join, relative } from 'node:path';

const root = new URL('..', import.meta.url).pathname;
const architecture = readFileSync(join(root, 'docs/TOOL_PLANE.md'), 'utf8');
const readme = readFileSync(join(root, 'README.md'), 'utf8');

function walk(dir) {
  const out = [];
  for (const entry of readdirSync(dir)) {
    const full = join(dir, entry);
    if (statSync(full).isDirectory()) out.push(...walk(full));
    else if (full.endsWith('.ts')) out.push(full);
  }
  return out;
}

const failures = [];
for (const file of walk(join(root, 'src'))) {
  const rel = relative(root, file).replace(/\\/g, '/');
  if (!architecture.includes(rel)) failures.push(`src module not documented in docs/TOOL_PLANE.md: ${rel}`);
}
for (const doc of ['docs/TOOL_PLANE.md', 'docs/INGESTION_RUNBOOK.md', 'docs/ADR-0025-tool-plane-placement.md', 'docs/LANDING_PLAN.md', 'docs/INFRA_REQUIREMENTS.md', 'docs/ADR-0026-firecracker-vm-runner.md', 'docs/ROADMAP.md', 'docs/EXECUTION_LOG.md', 'docs/RISK_REGISTER.md']) {
  const name = doc.replace('docs/', '');
  if (!readme.includes(name)) failures.push(`document not linked from README.md: ${doc}`);
}

// Risk register integrity: every row has a unique id, an owner and a status.
// A duplicated id (PR #20 added two `T-5` rows) makes "T-5 closed" ambiguous.
const register = readFileSync(join(root, 'docs/RISK_REGISTER.md'), 'utf8');
const seenRiskIds = new Map();
for (const [index, line] of register.split('\n').entries()) {
  // Every table body row is a risk row: skipping rows that do not start with
  // `T-` would let a malformed id (`X-3`, `t-3`, ``) escape the gate.
  if (!/^\|/.test(line) || /^\|\s*ID\s*\|/.test(line) || /^\|\s*-{3}/.test(line)) continue;
  const cells = line.split('|').slice(1, -1).map((cell) => cell.trim());
  const where = `docs/RISK_REGISTER.md:${index + 1}`;
  const id = cells[0];
  if (!/^T-\d+$/.test(id)) failures.push(`${where}: malformed risk id "${id}"`);
  if (seenRiskIds.has(id)) failures.push(`${where}: duplicate risk id ${id} (first at line ${seenRiskIds.get(id)})`);
  else seenRiskIds.set(id, index + 1);
  if (cells.length !== 6) failures.push(`${where}: ${id} has ${cells.length} columns, expected 6`);
  else if (!cells[4] || !cells[5]) failures.push(`${where}: ${id} has no owner or no status`);
}
if (seenRiskIds.size === 0) failures.push('docs/RISK_REGISTER.md: no risk rows found');

if (failures.length > 0) {
  process.stderr.write(`doc gate failed:\n${failures.map((line) => `  - ${line}`).join('\n')}\n`);
  process.exit(1);
}
process.stdout.write(`doc gate passed: ${walk(join(root, 'src')).length} modules, 9 documents, ${seenRiskIds.size} unique risk ids\n`);
