import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { config } from '../config.js';
import { finalizeFinding, normalizeCwe, normalizeOwasp } from '../schema.js';
import { redactEvidence, safeError } from '../utils.js';
import { probeTool, runTool } from './exec.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const bundledConfig = path.join(__dirname, 'rules', 'semgrep.yml');

function normalizePath(repoRoot, raw) {
  if (!raw) return '';
  const absolute = path.isAbsolute(raw) ? raw : path.resolve(repoRoot, raw);
  const relative = path.relative(repoRoot, absolute);
  if (relative.startsWith('..') || path.isAbsolute(relative)) return String(raw).split(path.sep).join('/');
  return relative.split(path.sep).join('/');
}

function parseCwe(metadata) {
  const values = Array.isArray(metadata?.cwe) ? metadata.cwe : metadata?.cwe ? [metadata.cwe] : [];
  for (const value of values) {
    const normalized = normalizeCwe(value);
    if (normalized) return normalized;
  }
  return null;
}

function parseOwasp(metadata) {
  const values = Array.isArray(metadata?.owasp) ? metadata.owasp : metadata?.owasp ? [metadata.owasp] : [];
  for (const value of values) {
    const normalized = normalizeOwasp(value);
    if (normalized) return normalized;
  }
  return null;
}

const SEVERITY = { ERROR: 'high', WARNING: 'medium', INFO: 'low' };

export async function runSemgrep(repoRoot, { index, signal } = {}) {
  const probe = await probeTool('semgrep');
  if (!probe.available) {
    return { status: 'unavailable', findings: [], version: null, error: 'semgrep is not installed', durationMs: 0 };
  }

  const rules = config.scanners.semgrepConfig || bundledConfig;
  const args = [
    '--json',
    '--quiet',
    '--metrics=off',
    '--disable-version-check',
    '--timeout',
    '60',
    '--max-target-bytes',
    '500000',
    '--config',
    rules,
    repoRoot,
  ];
  const result = await runTool('semgrep', args, { timeoutMs: config.scanners.timeoutMs, signal });
  if (!result.ok && !result.stdout?.trim()) {
    return {
      status: result.timedOut ? 'error' : 'error',
      findings: [],
      version: probe.version,
      error: result.error ?? 'semgrep failed',
      durationMs: result.durationMs,
    };
  }

  let parsed;
  try {
    parsed = JSON.parse(result.stdout);
  } catch {
    return {
      status: 'error',
      findings: [],
      version: probe.version,
      error: 'Could not parse semgrep JSON output',
      durationMs: result.durationMs,
    };
  }

  const findings = [];
  for (const [index_, raw] of (parsed.results ?? []).entries()) {
    if (!raw?.path) continue;
    const severity = SEVERITY[String(raw.extra?.severity ?? '').toUpperCase()] ?? 'medium';
    const cwe = parseCwe(raw.extra?.metadata);
    const owasp = parseOwasp(raw.extra?.metadata);
    const evidence = redactEvidence(raw.extra?.lines ?? '');
    const normalizedPath = normalizePath(repoRoot, raw.path);
    if (!index?.has(normalizedPath)) continue;
    findings.push(
      finalizeFinding(
        {
          cwe,
          owasp,
          severity,
          confidence: raw.extra?.metadata?.confidence === 'HIGH' ? 0.7 : 0.6,
          file: normalizedPath,
          lineStart: raw.start?.line ?? null,
          lineEnd: raw.end?.line ?? raw.start?.line ?? null,
          title: String(raw.check_id ?? 'Semgrep finding').split('.').at(-1).replace(/-/g, ' '),
          evidence,
          explanation: raw.extra?.message ?? 'Static analysis rule matched.',
          exploitScenario:
            'A request can reach this code path. Confirm the input flow in the verifier before treating it as exploitable.',
        },
        { source: 'semgrep', index: index_ },
      ),
    );
  }

  return {
    status: 'ok',
    findings,
    version: probe.version,
    durationMs: result.durationMs,
    error: null,
    rawCount: parsed.results?.length ?? 0,
    errors: (parsed.errors ?? []).slice(0, 5).map((error) => safeError(error)),
  };
}
