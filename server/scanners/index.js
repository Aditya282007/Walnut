import { runSemgrep } from './semgrep.js';
import { runGitleaks } from './gitleaks.js';
import { runOsv } from './osv.js';
import { probeTool } from './exec.js';
import { config } from '../config.js';

export async function scannerHealth({ force = false } = {}) {
  const [semgrep, gitleaks, osv] = await Promise.all([
    probeTool('semgrep', { force }),
    probeTool('gitleaks', { force }),
    probeTool('osv-scanner', { force }),
  ]);
  return {
    semgrep: { available: semgrep.available, version: semgrep.version, error: semgrep.error },
    gitleaks: { available: gitleaks.available, version: gitleaks.version, error: gitleaks.error },
    osv: { available: osv.available, version: osv.version, error: osv.error },
  };
}

/**
 * Run all installed scanners. A missing binary is recorded as "unavailable"
 * and never fails the audit.
 */
export async function runScanners(repoDir, { index, signal, source, onProgress = () => {} }) {
  const results = { semgrep: null, gitleaks: null, osv: null };
  const findings = [];
  const scanners = {};

  const run = async (name, label, fn) => {
    onProgress({ name, status: 'started', message: `Running ${label}…` });
    try {
      const result = await fn();
      results[name] = result;
      scanners[name] = {
        status: result.status,
        version: result.version ?? null,
        durationMs: result.durationMs ?? null,
        findings: result.findings.length,
        error: result.error ?? null,
      };
      findings.push(...result.findings);
      onProgress({
        name,
        status: result.status === 'ok' ? 'done' : result.status,
        message:
          result.status === 'ok'
            ? `${label}: ${result.findings.length} candidate finding(s)`
            : `${label}: ${result.status}${result.error ? ` (${result.error})` : ''}`,
        counts: result.findings.length,
      });
    } catch (error) {
      scanners[name] = { status: 'error', version: null, findings: 0, error: String(error?.message ?? error).slice(0, 300) };
      results[name] = { status: 'error', findings: [], error: scanners[name].error };
      onProgress({ name, status: 'error', message: `${label} failed: ${scanners[name].error}` });
    }
  };

  await run('semgrep', 'Semgrep', () => runSemgrep(repoDir, { index, signal }));
  // Merge semgrep sub-scanner results (bundled, vibe-code) into the scanners map.
  if (results.semgrep?.scanners) {
    for (const [subName, subInfo] of Object.entries(results.semgrep.scanners)) {
      scanners[`semgrep:${subName}`] = subInfo;
    }
  }
  await run('gitleaks', 'Gitleaks', () => runGitleaks(repoDir, { index, signal, source, gitHistory: config.scanners.gitHistory }));
  await run('osv', 'osv-scanner', () => runOsv(repoDir, { index, signal }));

  return { findings, scanners, results };
}
