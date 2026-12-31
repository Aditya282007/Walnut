import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { config } from '../config.js';
import { finalizeFinding } from '../schema.js';
import { redactEvidence, safeError } from '../utils.js';
import { probeTool, runTool } from './exec.js';
import { cloneRepository, cleanupDir } from '../ingest/git.js';

function severityFor(ruleId, tags) {
  const id = String(ruleId ?? '').toLowerCase();
  if (/private-key|aws|github-pat|gcp|azure|npm-token|slack/.test(id)) return 'critical';
  if ((tags ?? []).includes('private-key') || (tags ?? []).includes('key')) return 'critical';
  return 'high';
}

/** Normalize a leak's file path to a repo-relative path. */
function leakFilePath(leak, repoRoot) {
  const rawFile = String(leak.File ?? leak.file ?? '').replace(/\\/g, '/');
  const root = String(repoRoot).replace(/\\/g, '/');
  const relative = rawFile.startsWith(root)
    ? path.relative(root, rawFile).split(path.sep).join('/')
    : rawFile.replace(/^\.?\//, '');
  return relative;
}

function shouldSkipLeak(relative) {
  return /(^|\/)(?:node_modules|\.git|dist|build)\//.test(relative);
}

function buildLeakFinding(leak, relative, position) {
  const match = redactEvidence(leak.Match ?? leak.Secret ?? '');
  const lineStart = leak.StartLine ?? leak.startLine ?? null;
  return finalizeFinding(
    {
      cwe: 'CWE-798',
      owasp: 'A07:2021',
      severity: severityFor(leak.RuleID, leak.Tags),
      confidence: 0.88,
      file: relative,
      lineStart,
      lineEnd: leak.EndLine ?? leak.endLine ?? lineStart,
      title: `Hardcoded secret: ${leak.Description ?? leak.RuleID ?? 'credential'}`,
      evidence: match ? `${leak.RuleID ?? 'secret'}: ${match}` : String(leak.RuleID ?? 'secret'),
      explanation:
        leak.Description ??
        'A credential-like value was detected in the repository. Committed secrets remain in git history even after deletion.',
      exploitScenario:
        'Anyone with repository access (or the public repo itself) can reuse this credential against the associated service. Rotate it and move it to an environment variable.',
    },
    { source: 'gitleaks', index: position },
  );
}

async function parseGitleaksReport(reportPath, result) {
  let parsed = [];
  try {
    const text = await fs.readFile(reportPath, 'utf8');
    parsed = JSON.parse(text);
    if (!Array.isArray(parsed)) parsed = parsed.findings ?? parsed.leaks ?? [];
  } catch (error) {
    if (error.code === 'ENOENT' && !result.ok) {
      return { findings: [], error: result.error ?? 'gitleaks did not produce a report' };
    }
    parsed = [];
  }
  return { findings: parsed, error: null };
}

async function runGitleaksOnDir(gitleaksArgs, repoRoot, index, reportPath, label, positionOffset, signal) {
  const result = await runTool('gitleaks', gitleaksArgs, {
    timeoutMs: config.scanners.timeoutMs,
    signal,
  });

  const { findings: parsed, error } = await parseGitleaksReport(reportPath, result);
  const findings = [];
  let position = positionOffset;
  for (const leak of parsed) {
    const relative = leakFilePath(leak, repoRoot);
    if (!index?.has(relative)) continue;
    if (shouldSkipLeak(relative)) continue;
    findings.push(buildLeakFinding(leak, relative, position));
    position += 1;
  }

  return {
    findings,
    label,
    durationMs: result.durationMs,
    // gitleaks exits 0 with --exit-code 0 even when it finds leaks; treat a
    // successfully parsed report as success regardless of exit code. Only
    // report an error when the scanner genuinely failed to produce a report.
    error: parsed.length > 0 || result.ok ? null : error ?? safeError(result.error),
    rawCount: parsed.length,
    ok: parsed.length > 0 || result.ok,
  };
}

export async function runGitleaks(repoRoot, { index, signal, source, gitHistory = false } = {}) {
  const probe = await probeTool('gitleaks');
  if (!probe.available) {
    return { status: 'unavailable', findings: [], version: null, error: 'gitleaks is not installed', durationMs: 0 };
  }

  const baseArgs = [
    'detect',
    '--report-format',
    'json',
    '--exit-code',
    '0',
    '--redact',
  ];

  const allFindings = [];
  const scannerResults = [];
  let totalDurationMs = 0;
  let anyError = null;

  // 1. Working-tree scan (--no-git): fast, safe, no git history needed.
  const treeReportPath = path.join(os.tmpdir(), `walnut-gitleaks-tree-${Date.now()}-${Math.random().toString(36).slice(2)}.json`);
  const treeResult = await runGitleaksOnDir(
    [...baseArgs, '--source', repoRoot, '--no-git', '--report-path', treeReportPath],
    repoRoot,
    index,
    treeReportPath,
    'working tree',
    0,
    signal,
  );
  allFindings.push(...treeResult.findings);
  scannerResults.push(treeResult);
  totalDurationMs += treeResult.durationMs;
  if (treeResult.error) anyError = treeResult.error;
  await fs.rm(treeReportPath, { force: true }).catch(() => {});

  // 2. Git-history scan (opt-in): full-history clone, gitleaks without --no-git.
  if (gitHistory && source?.type === 'url' && source.url) {
    const historyDir = await cloneRepository(source.url, { signal, branch: source.branch, depth: undefined });
    try {
      const historyReportPath = path.join(os.tmpdir(), `walnut-gitleaks-hist-${Date.now()}-${Math.random().toString(36).slice(2)}.json`);
      const historyResult = await runGitleaksOnDir(
        [...baseArgs, '--source', historyDir.dir, '--report-path', historyReportPath],
        historyDir.dir,
        index,
        historyReportPath,
        'git history',
        allFindings.length,
        signal,
      );
      allFindings.push(...historyResult.findings);
      scannerResults.push(historyResult);
      totalDurationMs += historyResult.durationMs;
      if (historyResult.error && !anyError) anyError = historyResult.error;
      await fs.rm(historyReportPath, { force: true }).catch(() => {});
    } finally {
      await cleanupDir(historyDir.dir);
    }
  }

  const status = scannerResults.some((r) => r.ok || r.findings.length > 0) ? 'ok' : 'error';
  return {
    status,
    findings: allFindings,
    version: probe.version,
    durationMs: totalDurationMs,
    error: anyError,
    rawCount: scannerResults.reduce((sum, r) => sum + r.rawCount, 0),
    scanners: scannerResults.map((r) => ({ label: r.label, status: r.ok ? 'ok' : 'error', findings: r.findings.length, error: r.error })),
  };
}

export const gitleaksInternals = { leakFilePath, shouldSkipLeak, buildLeakFinding };
