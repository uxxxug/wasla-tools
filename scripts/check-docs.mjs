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

if (failures.length > 0) {
  process.stderr.write(`doc gate failed:\n${failures.map((line) => `  - ${line}`).join('\n')}\n`);
  process.exit(1);
}
process.stdout.write(`doc gate passed: ${walk(join(root, 'src')).length} modules, 9 documents\n`);
