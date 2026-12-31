import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { config } from '../config.js';
import { finalizeFinding } from '../schema.js';
import { redactEvidence, safeError } from '../utils.js';
import { probeTool, runTool } from './exec.js';

function severityFor(ruleId, tags) {
  const id = String(ruleId ?? '').toLowerCase();
  if (/private-key|aws|github-pat|gcp|azure|npm-token|slack/.test(id)) return 'critical';
  if ((tags ?? []).includes('private-key') || (tags ?? []).includes('key')) return 'critical';
  return 'high';
}

export async function runGitleaks(repoRoot, { index, signal } = {}) {
  const probe = await probeTool('gitleaks');
  if (!probe.available) {
    return { status: 'unavailable', findings: [], version: null, error: 'gitleaks is not installed', durationMs: 0 };
  }

  const reportPath = path.join(os.tmpdir(), `walnut-gitleaks-${Date.now()}-${Math.random().toString(36).slice(2)}.json`);
  const args = [
    'detect',
    '--source',
    repoRoot,
    '--report-format',
    'json',
    '--report-path',
    reportPath,
    '--no-git',
    '--exit-code',
    '0',
    '--redact',
  ];

  try {
    const result = await runTool('gitleaks', args, {
      timeoutMs: config.scanners.timeoutMs,
      signal,
    });

    let parsed = [];
    try {
      const text = await fs.readFile(reportPath, 'utf8');
      parsed = JSON.parse(text);
      if (!Array.isArray(parsed)) parsed = parsed.findings ?? parsed.leaks ?? [];
    } catch (error) {
      if (error.code === 'ENOENT' && !result.ok) {
        return {
          status: 'error',
          findings: [],
          version: probe.version,
          error: result.error ?? 'gitleaks did not produce a report',
          durationMs: result.durationMs,
        };
      }
      parsed = [];
    }

    const findings = [];
    for (const [position, leak] of parsed.entries()) {
      const rawFile = String(leak.File ?? leak.file ?? '').replace(/\\/g, '/');
      const relative = rawFile.startsWith(repoRoot)
        ? path.relative(repoRoot, rawFile).split(path.sep).join('/')
        : rawFile.replace(/^\.?\//, '');
      if (!index?.has(relative)) continue;
      if (/(^|\/)(?:node_modules|\.git|dist|build)\//.test(relative)) continue;

      const match = redactEvidence(leak.Match ?? leak.Secret ?? '');
      const lineStart = leak.StartLine ?? leak.startLine ?? null;
      findings.push(
        finalizeFinding(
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
        ),
      );
    }

    return {
      status: 'ok',
      findings,
      version: probe.version,
      durationMs: result.durationMs,
      error: result.ok || findings.length > 0 ? null : safeError(result.error),
      rawCount: parsed.length,
    };
  } finally {
    await fs.rm(reportPath, { force: true }).catch(() => {});
  }
}
