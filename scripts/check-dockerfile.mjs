// Static gate for the control-plane image definition (Dockerfile,
// .dockerignore). Runs in the required CI job through
// tests/check-dockerfile.test.ts, so a change that weakens the image fails
// in the same commit even where no Docker daemon is available.
//
// Usage: node scripts/check-dockerfile.mjs [Dockerfile] [.dockerignore]
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const dockerfilePath = process.argv[2] ?? join(root, 'Dockerfile');
const ignorePath = process.argv[3] ?? join(root, '.dockerignore');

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
console.log(`dockerfile gate passed: ${froms.length} pinned stages, final USER ${users[users.length - 1].args.trim()}`);
