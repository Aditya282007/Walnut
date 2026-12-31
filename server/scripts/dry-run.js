/**
 * Deterministic dry run against a local directory (no Ollama required).
 * Usage: node server/scripts/dry-run.js [repo-dir]
 */
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { RepoIndex } from '../ingest/file-index.js';
import * as recon from '../agents/recon.js';
import * as orchestrator from '../agents/orchestrator.js';
import * as verifier from '../agents/verifier.js';
import { formatLocation } from '../schema.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(process.argv[2] ?? path.join(__dirname, '..', 'test', 'fixtures', 'vulnerable-app'));
const index = await RepoIndex.build(root);

const context = {
  index,
  signal: new AbortController().signal,
  scannerFindings: [],
  hasLlm: false,
  llmEnabled: false,
  includeTests: true,
  progress: (event) => {
    if (process.env.VERBOSE) console.log(`[${event.agent ?? 'pipeline'}] ${event.message}`);
  },
  scanPatch: () => {},
  saveRaw: async () => {},
  scanId: 'dryrun',
};

await recon.run(context);
const candidates = await orchestrator.run(context);
const result = await verifier.run(context);

console.log(`\nCandidates: ${candidates.length}`);
for (const finding of result.findings) {
  console.log(
    `${finding.status.toUpperCase().padEnd(9)} ${finding.severity.padEnd(8)} ${formatLocation(finding).padEnd(52)} ${finding.source.padEnd(20)} ${finding.title ?? finding.cwe}`,
  );
}
console.log(`\nConfirmed: ${result.confirmed.length}  Rejected: ${result.rejected.length}`);
