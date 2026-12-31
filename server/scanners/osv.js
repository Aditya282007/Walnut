import path from 'node:path';
import { config } from '../config.js';
import { finalizeFinding, normalizeCwe } from '../schema.js';
import { truncate } from '../utils.js';
import { probeTool, runTool } from './exec.js';

const SEVERITY = {
  CRITICAL: 'critical',
  HIGH: 'high',
  MODERATE: 'medium',
  MEDIUM: 'medium',
  LOW: 'low',
};

function versionOf(output = '') {
  const match = output.match(/(?:osv-scanner(?:\s+version:?)?|version:?)\s*v?(\d+)\./i);
  return match ? Number.parseInt(match[1], 10) : null;
}

function severityOf(vulnerability) {
  const database = vulnerability.database_specific ?? {};
  const affected = vulnerability.affected?.[0]?.database_specific ?? {};
  const raw = database.severity ?? affected.severity;
  if (raw && SEVERITY[String(raw).toUpperCase()]) return SEVERITY[String(raw).toUpperCase()];
  for (const entry of vulnerability.severity ?? []) {
    const score = typeof entry.score === 'string' ? Number.parseFloat(entry.score) : null;
    if (Number.isFinite(score)) {
      if (score >= 9) return 'critical';
      if (score >= 7) return 'high';
      if (score >= 4) return 'medium';
      return 'low';
    }
    const vector = String(entry.score ?? '');
    const cvss = vector.match(/CVSS:[^/]+\/.*\/S:[^/]+\/.*\/C:[^/]+\/I:[^/]+\/A:[^/]+/);
    if (cvss) {
      // Avoid overstating unknown vectors; leave to database severity.
    }
  }
  return 'medium';
}

function fixedVersion(vulnerability) {
  for (const affected of vulnerability.affected ?? []) {
    for (const range of affected.ranges ?? []) {
      const fixed = (range.events ?? []).find((event) => event.fixed)?.fixed;
      if (fixed) return fixed;
    }
  }
  return null;
}

function collectEntries(parsed) {
  const entries = [];
  for (const result of parsed?.results ?? []) {
    const sourcePath = result.source?.path ?? result.source ?? null;
    if (Array.isArray(result.packages)) {
      for (const pkg of result.packages) {
        const vulnerabilities = pkg.vulnerabilities ?? pkg.groups?.flatMap((group) => group.vulnerabilities ?? []) ?? [];
        for (const vulnerability of vulnerabilities) {
          if (!vulnerability?.id) continue;
          entries.push({ sourcePath, package: pkg.package ?? {}, vulnerability });
        }
      }
    }
    for (const vulnerability of result.vulnerabilities ?? []) {
      if (!vulnerability?.id) continue;
      entries.push({ sourcePath, package: result.package ?? vulnerability.package ?? {}, vulnerability });
    }
  }
  return entries;
}

async function dependencyLocations(index) {
  const locations = new Map();
  const manifests = index.files.filter((file) => path.basename(file.path) === 'package.json').slice(0, 40);
  for (const manifest of manifests) {
    const content = await index.read(manifest.path);
    if (!content) continue;
    let parsed;
    try {
      parsed = JSON.parse(content);
    } catch {
      continue;
    }
    const lines = content.split(/\r?\n/);
    for (const section of ['dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies']) {
      for (const name of Object.keys(parsed[section] ?? {})) {
        if (locations.has(name)) continue;
        const line = lines.findIndex((text) => text.includes(`"${name}"`)) + 1;
        locations.set(name, {
          file: manifest.path,
          lineStart: line || null,
          lineEnd: line || null,
          version: parsed[section][name],
          dev: section !== 'dependencies' && section !== 'optionalDependencies',
        });
      }
    }
  }
  return locations;
}

async function tryRun(args, opts) {
  return runTool('osv-scanner', args, opts);
}

export async function runOsv(repoRoot, { index, signal } = {}) {
  const probe = await probeTool('osv-scanner');
  if (!probe.available) {
    return { status: 'unavailable', findings: [], version: null, error: 'osv-scanner is not installed', durationMs: 0 };
  }

  const major = versionOf(`${probe.version ?? ''}`);
  let result;
  if (major !== null && major >= 2) {
    result = await tryRun(
      ['scan', 'source', '--recursive', '--format', 'json', repoRoot],
      { timeoutMs: config.scanners.timeoutMs, signal },
    );
    if (!result.ok && !result.stdout?.trim()) {
      result = await tryRun(
        ['--recursive', '--format', 'json', repoRoot],
        { timeoutMs: config.scanners.timeoutMs, signal },
      );
    }
  } else {
    result = await tryRun(
      ['--recursive', '--format', 'json', repoRoot],
      { timeoutMs: config.scanners.timeoutMs, signal },
    );
    if (!result.ok && !result.stdout?.trim()) {
      result = await tryRun(
        ['scan', 'source', '--recursive', '--format', 'json', repoRoot],
        { timeoutMs: config.scanners.timeoutMs, signal },
      );
    }
  }

  const stdout = result.stdout ?? '';
  const start = stdout.indexOf('{');
  if (start === -1) {
    return {
      status: result.timedOut ? 'error' : 'error',
      findings: [],
      version: probe.version,
      error: result.ok ? 'osv-scanner returned no JSON' : result.error ?? 'osv-scanner failed',
      durationMs: result.durationMs,
    };
  }

  let parsed;
  try {
    parsed = JSON.parse(stdout.slice(start));
  } catch {
    return {
      status: 'error',
      findings: [],
      version: probe.version,
      error: 'Could not parse osv-scanner JSON output',
      durationMs: result.durationMs,
    };
  }

  const locations = await dependencyLocations(index);
  const entries = collectEntries(parsed);
  const findings = [];
  for (const [position, entry] of entries.entries()) {
    const name = entry.package?.name;
    if (!name) continue;
    const location = locations.get(name);
    const file = location?.file ?? (entry.sourcePath && index.has(entry.sourcePath) ? entry.sourcePath : null);
    if (!file) continue;
    const vulnerability = entry.vulnerability;
    const fixed = fixedVersion(vulnerability);
    const summary = vulnerability.summary ?? vulnerability.details ?? 'Known vulnerable dependency';
    const severity = severityOf(vulnerability);
    const cwe = normalizeCwe(vulnerability.database_specific?.cwe_ids?.[0]) ?? 'CWE-1104';
    findings.push(
      finalizeFinding(
        {
          cwe,
          owasp: 'A06:2021',
          severity,
          confidence: 0.85,
          file,
          lineStart: location?.lineStart ?? null,
          lineEnd: location?.lineEnd ?? location?.lineStart ?? null,
          title: `${name} ${entry.package?.version ?? ''}: ${vulnerability.id}`.trim(),
          evidence: location?.lineStart
            ? `"${name}": "${location.version}"`
            : `${name}${entry.package?.version ? `@${entry.package.version}` : ''}`,
          explanation: truncate(`${summary} (${vulnerability.id}${vulnerability.aliases?.length ? `, ${vulnerability.aliases.slice(0, 3).join(', ')}` : ''})`, 1200),
          exploitScenario:
            'An attacker can target the vulnerable code path in this dependency through the application feature that uses it. Check reachability and upgrade to a fixed release.',
          fix: fixed ? `Upgrade ${name} to ${fixed} or later.` : null,
        },
        { source: 'osv-scanner', index: position },
      ),
    );
  }

  return {
    status: 'ok',
    findings,
    version: probe.version,
    durationMs: result.durationMs,
    error: result.ok ? null : result.error ?? null,
    rawCount: entries.length,
  };
}
