// Static gate for the control-plane image definition (Dockerfile,
// .dockerignore). Runs in the required CI job through
// tests/check-dockerfile.test.ts, so a change that weakens the image fails
// in the same commit even where no Docker daemon is available.
//
// It also holds the image to the Node major CI tests on: every `node-version`
// in the CI workflow must have the same major as every Node base image (the
// build stage `node:<major>-…` and the distroless `nodejs<major>-…` runtime),
// so the image never ships a Node release CI did not run.
//
// Usage: node scripts/check-dockerfile.mjs [Dockerfile] [.dockerignore] [ci workflow]
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const dockerfilePath = process.argv[2] ?? join(root, 'Dockerfile');
const ignorePath = process.argv[3] ?? join(root, '.dockerignore');
const workflowPath = process.argv[4] ?? join(root, '.github', 'workflows', 'ci.yml');

/** Logical instructions: comments dropped, `\` continuations joined. */
function instructions(text) {
  const out = [];
  let current = '';
  for (const raw of text.split('\n')) {
    const line = raw.trim();
    if (!current && (line === '' || line.startsWith('#'))) continue;
    current += (current ? ' ' : '') + line.replace(/\\$/, '').trim();
    if (!line.endsWith('\\')) {
      const [word, ...rest] = current.split(/\s+/);
      out.push({ op: word.toUpperCase(), args: rest.join(' ') });
      current = '';
    }
  }
  return out;
}

const failures = [];
const all = instructions(readFileSync(dockerfilePath, 'utf8'));
const froms = all.map((x, i) => [x, i]).filter(([x]) => x.op === 'FROM');
if (froms.length === 0) failures.push('no FROM instruction');
for (const [from] of froms) {
  const image = from.args.split(/\s+/)[0];
  if (!/@sha256:[0-9a-f]{64}$/.test(image)) failures.push(`base image not pinned by digest: ${image}`);
}
// Node major: one for every stage, and the same one CI runs.
const imageMajors = new Set();
for (const [from] of froms) {
  const image = from.args.split(/\s+/)[0];
  const m = /^(?:docker\.io\/)?(?:library\/)?node:(\d+)[.\-@]/.exec(image) ?? /\/distroless\/nodejs(\d+)-/.exec(image);
  if (!m) failures.push(`base image is not a Node image with a major version in its name: ${image}`);
  else imageMajors.add(Number(m[1]));
}
if (imageMajors.size > 1) failures.push(`stages use different Node majors: ${[...imageMajors].join(', ')}`);
let workflow = '';
try {
  workflow = readFileSync(workflowPath, 'utf8');
} catch {
  failures.push(`missing ${workflowPath}`);
}
const ciVersions = [...workflow.matchAll(/^\s*node-version:\s*["']?([^"'\s#]+)["']?/gm)].map((m) => m[1]);
if (workflow && ciVersions.length === 0) failures.push(`${workflowPath} sets no node-version`);
for (const version of ciVersions) {
  const major = /^v?(\d+)(\.|$)/.exec(version);
  if (!major) failures.push(`CI node-version must name a major: ${version}`);
  else if (imageMajors.size === 1 && !imageMajors.has(Number(major[1]))) {
    failures.push(`CI runs Node ${version} but the image ships Node ${[...imageMajors][0]}: the image must use the Node major CI tests`);
  }
}
const finalStart = froms.length ? froms[froms.length - 1][1] : 0;
const final = all.slice(finalStart);
for (const x of all) {
  if (x.op === 'ADD') failures.push(`ADD is not allowed (use COPY from the build context): ADD ${x.args}`);
  if ((x.op === 'ARG' || x.op === 'ENV') && /(SECRET|TOKEN|PASSWORD|PASSWD|PRIVATE|CREDENTIAL|API_?KEY|ACCESS_?KEY)/i.test(x.args)) {
    failures.push(`${x.op} must not carry secrets: ${x.op} ${x.args}`);
  }
  if (x.op === 'RUN' && /\b(curl|wget)\b/.test(x.args)) failures.push(`RUN must not fetch from the network outside the lockfile: RUN ${x.args}`);
  if (x.op === 'RUN' && /\bnpm\s+(install|i)\b/.test(x.args)) failures.push(`use "npm ci" (lockfile), not npm install: RUN ${x.args}`);
  if (x.op === 'RUN' && /\bsudo\b|chmod\s+[0-7]*[4-7][0-7]{3}\b|\bsetcap\b/.test(x.args)) failures.push(`RUN must not add privileges: RUN ${x.args}`);
}
const users = final.filter((x) => x.op === 'USER');
if (users.length === 0) failures.push('final stage has no USER (would run as root)');
else {
  const user = users[users.length - 1].args.trim();
  const [uid, gid] = user.split(':');
  if (!/^\d+$/.test(uid ?? '') || Number(uid) === 0) failures.push(`final USER must be a numeric non-zero uid, got "${user}"`);
  if (gid !== undefined && (!/^\d+$/.test(gid) || Number(gid) === 0)) failures.push(`final USER group must be a numeric non-zero gid, got "${user}"`);
}
const lastUserIndex = final.map((x) => x.op).lastIndexOf('USER');
if (final.slice(lastUserIndex + 1).some((x) => x.op === 'RUN')) failures.push('RUN after the final USER');
const cmd = final.filter((x) => x.op === 'CMD' || x.op === 'ENTRYPOINT');
if (cmd.length === 0) failures.push('final stage has no CMD/ENTRYPOINT');
for (const x of cmd) if (!x.args.trim().startsWith('[')) failures.push(`${x.op} must use the exec (JSON) form: ${x.op} ${x.args}`);
if (final.some((x) => x.op === 'ENV' && /\bNODE_ENV\s*=\s*(?!production\b)/.test(x.args))) failures.push('final stage must not set a non-production NODE_ENV');
if (!final.some((x) => x.op === 'ENV' && /\bNODE_ENV\s*=\s*production\b/.test(x.args))) failures.push('final stage must set NODE_ENV=production');

let ignore = '';
try {
  ignore = readFileSync(ignorePath, 'utf8');
} catch {
  failures.push(`missing ${ignorePath}`);
}
const patterns = ignore.split('\n').map((l) => l.trim()).filter((l) => l && !l.startsWith('#'));
if (patterns[0] !== '**') failures.push('.dockerignore must start with "**" (deny by default, then allow what the build needs)');
for (const p of patterns.filter((l) => l.startsWith('!'))) {
  if (/^!(\.git|\.env|evidence|state|node_modules|dist)\b/.test(p.slice(0)) || /\.env|secret|\.pem|\.key/i.test(p)) failures.push(`.dockerignore must not re-include ${p}`);
}

if (failures.length) {
  for (const f of failures) console.error(`dockerfile gate: ${f}`);
  process.exit(1);
}
console.log(`dockerfile gate passed: ${froms.length} pinned stages, Node ${[...imageMajors][0]} (CI ${[...new Set(ciVersions)].join(', ')}), final USER ${users[users.length - 1].args.trim()}`);
