/**
 * End-to-end walkthrough: ingest → scan → install → health → plan → run,
 * with a stub runner. Prints one JSON document so the transcript is evidence
 * rather than narrative.
 */
import { EvidenceLedger } from '../src/evidence.js';
import { ToolRegistry } from '../src/registry.js';
import { Orchestrator } from '../src/orchestrator.js';
import { isolationProfile } from '../src/policy.js';
import { planInstall } from '../src/adapters/index.js';
import type { ToolManifest } from '../src/contracts.js';

const digest = `sha256:${'a'.repeat(64)}`;

const manifest: ToolManifest = {
  id: 'acme/extractor',
  name: 'extractor',
  kind: 'cli',
  version: '1.2.3',
  source: {
    url: 'https://github.com/acme/extractor/releases/download/v1.2.3/extractor-linux-amd64',
    ref: 'v1.2.3',
    digest,
    license: 'MIT',
    vendor: 'acme',
  },
  capabilities: [
    {
      name: 'text.extract',
      version: '1.0.0',
      input: { type: 'object', required: ['text'], properties: { text: { type: 'string' } }, additionalProperties: false },
      output: {
        type: 'object',
        required: ['text', 'length'],
        properties: { text: { type: 'string' }, length: { type: 'integer' } },
        additionalProperties: false,
      },
      sideEffects: 'none',
    },
  ],
  runtime: { memoryMb: 2048, cpus: 4, network: [], writablePaths: ['/tmp'], privileged: false },
  secrets: [],
  localPatches: [],
  tests: [{ name: 'upstream', command: 'npm test' }],
  ingestedAt: '2026-12-09',
};

const ledger = new EvidenceLedger();
const registry = new ToolRegistry(ledger);
registry.register(manifest);

const plan = planInstall(manifest);
const profile = isolationProfile({ manifest });
const source = ledger.append({ kind: 'source-identified', phase: 'verified', subject: manifest.id, artifactDigest: digest, issuer: 'adapter:cli' });
registry.transition({ id: manifest.id, to: 'scanning', evidenceId: source.id, actor: 'demo' });

const scanRecord = ledger.append({
  kind: 'scan',
  phase: 'verified',
  subject: manifest.id,
  artifactDigest: digest,
  issuer: 'scanner:demo',
  payload: { license: 'MIT', critical: 0, high: 0, medium: 2 },
});
const scan = {
  licenseSpdx: 'MIT',
  licenseCompatible: true,
  vulnerabilities: { critical: 0, high: 0, medium: 2, low: 0 },
  dependencyCount: 9,
  unpinnedDependencies: [],
  verdict: 'pass' as const,
  notes: [],
};
registry.transition({ id: manifest.id, to: 'accepted', evidenceId: scanRecord.id, actor: 'demo', scan });

const install = ledger.append({ kind: 'install', phase: 'verified', subject: manifest.id, artifactDigest: digest, issuer: 'runner:r1', payload: { measuredBy: 'sha256sum' } });
registry.transition({ id: manifest.id, to: 'installed', evidenceId: install.id, actor: 'demo' });

const health = ledger.append({ kind: 'healthcheck', phase: 'verified', subject: manifest.id, artifactDigest: digest, issuer: 'runner:r1', payload: { probe: '--version', stdout: '1.2.3' } });
registry.transition({ id: manifest.id, to: 'available', evidenceId: health.id, actor: 'demo' });

const orchestrator = new Orchestrator({
  registry,
  ledger,
  executor: {
    async execute() {
      return { ok: true, output: { text: 'wasla', length: 5 }, detail: 'stub runner', measuredDigest: digest, durationMs: 7 };
    },
  },
});

const task = {
  id: 'demo-task',
  goal: 'extract text',
  steps: [{ capability: 'text.extract', input: { text: 'wasla' } }],
};

const run = await orchestrator.run(orchestrator.plan(task));

// Negative control: the same machinery refuses a digest that does not match.
const refusing = new Orchestrator({
  registry,
  ledger,
  executor: {
    async execute() {
      return { ok: true, output: { text: 'wasla', length: 5 }, detail: 'wrong binary', measuredDigest: `sha256:${'b'.repeat(64)}`, durationMs: 3 };
    },
  },
});
const refusedRun = await refusing.run(refusing.plan({ ...task, id: 'demo-task-2' }));

process.stdout.write(
  JSON.stringify(
    {
      tool: { id: manifest.id, state: registry.get(manifest.id).state },
      requested: { memoryMb: manifest.runtime.memoryMb, cpus: manifest.runtime.cpus },
      granted: { memoryMb: profile.memoryMb, cpus: profile.cpus, risk: profile.risk, network: profile.network, filesystem: profile.filesystem },
      installPlan: plan.steps.map((step) => step.op),
      registryAudit: registry.audit(),
      discrepancies: registry.discrepancies(),
      run: { status: run.status, result: run.result, attempts: run.steps[0]?.attempts.length },
      negativeControl: { status: refusedRun.status, failure: refusedRun.failure, detail: refusedRun.steps[0]?.attempts[0]?.detail },
      evidenceRecords: ledger.all().length,
      evidencePhases: [...new Set(ledger.all().map((record) => record.phase))],
    },
    null,
    2,
  ) + '\n',
);
