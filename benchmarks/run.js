#!/usr/bin/env node
/**
 * Walnut benchmark runner.
 *
 * Usage:
 *   npm run bench -- <target-id-or-dir> [--no-llm]
 *   npm run bench -- --list
 *
 * Runs the real audit pipeline against the target source in an isolated temp
 * DATA_DIR, compares confirmed findings with the target's expected.json, prints
 * a Markdown summary and appends it to benchmarks/results/<date>.md.
 */
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createZip } from '../server/test/helpers/zip-builder.js';
import {
  computeMetrics,
  formatPercent,
  loadTarget,
  matchFindings,
  renderRunMarkdown,
} from './lib.js';

const BENCH_DIR = path.dirname(fileURLToPath(import.meta.url));
const ROOT_DIR = path.resolve(BENCH_DIR, '..');
const TARGETS_DIR = path.join(BENCH_DIR, 'targets');
const RESULTS_DIR = path.join(BENCH_DIR, 'results');

const SKIP_DIRS = new Set([
  '.git',
  'node_modules',
  'dist',
  'build',
  'coverage',
  '.tmp',
  '.playwright-mcp',
  '.cache',
  '.next',
  '.nuxt',
  '.venv',
  'venv',
  '__pycache__',
]);

function usage() {
  return [
    'Usage: npm run bench -- <target-id-or-dir>',
    '       npm run bench -- list',
    '       node benchmarks/run.js --list',
    '',
    'Targets live in benchmarks/targets/<id>/ with target.json and expected.json.',
    'Local targets are zipped in memory and scanned through the normal ingest path;',
    'GitHub targets are cloned by the normal pipeline.',
    '',
    'Deterministic smoke test without Ollama:',
    '  WALNUT_BENCH_NO_LLM=1 npm run bench -- <target>   (recommended with npm)',
    '  node benchmarks/run.js <target> --llm-off          (direct node invocation)',
    '  npm runs --no-* flags as config and strips them, so use the env var above.',
  ].join('\n');
}

async function exists(file) {
  try {
    await fs.access(file);
    return true;
  } catch {
    return false;
  }
}

async function resolveTarget(arg) {
  const direct = path.resolve(process.cwd(), arg);
  if (await exists(path.join(direct, 'target.json'))) return direct;
  const byId = path.join(TARGETS_DIR, arg);
  if (await exists(path.join(byId, 'target.json'))) return byId;
  throw new Error(`Unknown benchmark target "${arg}". Run "npm run bench -- --list" to see available targets.`);
}

async function listTargets() {
  const entries = await fs.readdir(TARGETS_DIR, { withFileTypes: true });
  const rows = [];
  for (const entry of entries.filter((item) => item.isDirectory()).sort((a, b) => a.name.localeCompare(b.name))) {
    try {
      const loaded = await loadTarget(path.join(TARGETS_DIR, entry.name));
      const source = loaded.target.source;
      const origin = source.type === 'local' ? `local:${source.path}` : source.url;
      rows.push(
        `| \`${loaded.target.id}\` | ${loaded.target.name ?? ''} | ${origin} | ${loaded.entries.length} | ${loaded.target.primary ? 'yes' : ''} |`,
      );
    } catch (error) {
      rows.push(`| \`${entry.name}\` | _invalid: ${String(error.message).replace(/\|/g, '\\|')}_ | | | |`);
    }
  }
  console.log('| Target | Name | Source | Expected | Primary |');
  console.log('| --- | --- | --- | ---: | --- |');
  for (const row of rows) console.log(row);
}

async function collectLocalEntries(rootDir, excludes = []) {
  const skipPaths = new Set(excludes.map((item) => String(item).replace(/\\/g, '/').replace(/^\.\//, '')));
  const entries = [];

  async function walk(dir, relative) {
    const dirents = await fs.readdir(dir, { withFileTypes: true });
    dirents.sort((a, b) => a.name.localeCompare(b.name));
    for (const dirent of dirents) {
      const relPath = relative ? `${relative}/${dirent.name}` : dirent.name;
      if (skipPaths.has(relPath) || skipPaths.has(dirent.name)) continue;
      if (dirent.isSymbolicLink()) continue;
      const full = path.join(dir, dirent.name);
      if (dirent.isDirectory()) {
        if (SKIP_DIRS.has(dirent.name)) continue;
        await walk(full, relPath);
      } else if (dirent.isFile()) {
        const stat = await fs.stat(full);
        if (stat.size > 2 * 1024 * 1024) continue;
        entries.push({ name: relPath, data: await fs.readFile(full) });
        if (entries.length > 4500) throw new Error('Local target has too many files for the benchmark ZIP');
      }
    }
  }

  const stat = await fs.stat(rootDir);
  if (!stat.isDirectory()) throw new Error(`Local target is not a directory: ${rootDir}`);
  await walk(rootDir, '');
  return entries;
}

async function prepareScanSource(target) {
  const source = target.source ?? {};
  if (source.type === 'github' || source.type === 'url') {
    return {
      scanSource: {
        type: 'url',
        url: source.url,
        ...(source.branch ? { branch: source.branch } : {}),
        target: target.id,
      },
      buffer: undefined,
    };
  }
  if (source.type === 'local') {
    const dir = path.resolve(ROOT_DIR, source.path ?? '.');
    if (!(await exists(dir))) throw new Error(`Local target path does not exist: ${dir}`);
    const entries = await collectLocalEntries(dir, source.exclude ?? []);
    return {
      scanSource: { type: 'zip', name: `${target.id}.zip`, target: target.id, localPath: source.path },
      buffer: createZip(entries),
    };
  }
  throw new Error(`Unsupported target source type "${source.type}"`);
}

function localDateString(date) {
  const year = date.getFullYear();
  const month = String(date.getMonth() + 1).padStart(2, '0');
  const day = String(date.getDate()).padStart(2, '0');
  return `${year}-${month}-${day}`;
}

async function main() {
  const argv = process.argv.slice(2);
  const flags = new Set(argv.filter((item) => item.startsWith('--')));
  const positional = argv.filter((item) => !item.startsWith('--'));

  if (flags.has('--help') || flags.has('-h') || positional[0] === 'help') {
    console.log(usage());
    return;
  }
  if (flags.has('--list') || positional[0] === 'list') {
    await listTargets();
    return;
  }
  if (positional.length !== 1) {
    console.error(usage());
    process.exitCode = 1;
    return;
  }

  const targetDir = await resolveTarget(positional[0]);
  const loaded = await loadTarget(targetDir);
  const { target, entries, expectedDoc, lineTolerance } = loaded;

  if (flags.has('--no-llm') || flags.has('--llm-off') || process.env.WALNUT_BENCH_NO_LLM === '1') {
    // Force llmStatus() to fail fast without changing any core code; the pipeline
    // records the LLM as unavailable and continues with deterministic stages.
    process.env.OLLAMA_BASE_URL = 'http://127.0.0.1:9';
  }

  const dataDir = await fs.mkdtemp(path.join(os.tmpdir(), 'walnut-bench-data-'));
  process.env.DATA_DIR = dataDir;

  let unsubscribe = () => {};
  try {
    const { runPipeline } = await import('../server/jobs/pipeline.js');
    const { storage } = await import('../server/storage.js');
    const events = await import('../server/events.js');

    // Evaluated after DATA_DIR is set so the pipeline writes only to the isolated dir.
    const { scanSource, buffer } = await prepareScanSource(target);

    console.log(`Benchmark target: ${target.name ?? target.id} (${target.id})`);
    console.log(`Expected issues: ${entries.length} (tolerance ${lineTolerance} lines unless overridden per entry)`);
    console.log(`Source: ${target.source.type === 'local' ? `local ${target.source.path}` : target.source.url}`);
    console.log('Running the audit pipeline in an isolated data directory...\n');

    const scan = await storage.createScan({ source: scanSource, llm: null });

    unsubscribe = events.subscribe(scan.id, (event) => {
      if (event.type !== 'progress') return;
      if (!['started', 'done', 'error', 'warning'].includes(event.status)) return;
      const label = event.agent ?? 'Pipeline';
      const phase = event.phase ? `[${event.phase}] ` : '';
      console.log(`${phase}${label}: ${event.status}${event.message ? ` — ${event.message}` : ''}`);
    });

    const started = Date.now();
    await runPipeline(scan.id, { source: scanSource, buffer });
    const durationMs = Date.now() - started;

    const finalScan = await storage.getScan(scan.id);
    if (!finalScan) throw new Error('Scan record disappeared from the isolated data directory');
    if (finalScan.status !== 'completed') {
      throw new Error(`Pipeline finished with status "${finalScan.status}": ${finalScan.error ?? 'unknown error'}`);
    }

    const allFindings = await storage.getFindings(scan.id);
    const confirmed = allFindings.filter((finding) => finding.status === 'confirmed');
    const rejected = allFindings.filter((finding) => finding.status === 'rejected');
    const match = matchFindings(entries, confirmed, { defaultTolerance: lineTolerance });
    const metrics = computeMetrics(entries, confirmed, match);

    const generatedAt = new Date();
    const section = renderRunMarkdown({
      target: {
        ...target,
        source: { ...target.source, verifiedCommit: target.source?.verifiedCommit ?? expectedDoc.verifiedCommit },
      },
      expected: entries,
      findings: allFindings,
      confirmed,
      rejected,
      match,
      metrics,
      scan: finalScan,
      durationMs,
      generatedAt,
    });

    await fs.mkdir(RESULTS_DIR, { recursive: true });
    const resultFile = path.join(RESULTS_DIR, `${localDateString(generatedAt)}.md`);
    const sectionWithEnding = `${section.trimEnd()}\n`;
    if (await exists(resultFile)) {
      const existing = await fs.readFile(resultFile, 'utf8');
      await fs.writeFile(resultFile, `${existing.trimEnd()}\n\n---\n\n${sectionWithEnding}`, 'utf8');
    } else {
      await fs.writeFile(
        resultFile,
        `# Walnut benchmark results — ${localDateString(generatedAt)}\n\n${sectionWithEnding}`,
        'utf8',
      );
    }

    console.log('');
    console.log(section);
    console.log(`Saved: ${path.relative(process.cwd(), resultFile)}`);
    console.log(
      `Summary: TP=${metrics.tp} FP=${metrics.fp} FN=${metrics.fn} precision=${formatPercent(metrics.precision)} recall=${formatPercent(metrics.recall)}`,
    );
  } finally {
    unsubscribe();
    await fs.rm(dataDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 }).catch((error) => {
      console.warn(`[benchmark] could not remove temp data dir: ${error.message}`);
    });
  }
}

main().catch((error) => {
  console.error(`Benchmark failed: ${error?.message ?? error}`);
  process.exitCode = 1;
});
