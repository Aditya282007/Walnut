/**
 * Benchmark matching and reporting helpers.
 *
 * Pure functions only: this module must not import server config or storage,
 * because the benchmark CLI sets DATA_DIR before loading the pipeline.
 */
import fs from 'node:fs/promises';
import path from 'node:path';

export const DEFAULT_LINE_TOLERANCE = 5;

const CWE_CATEGORIES = new Map([
  ['CWE-94', 'code-injection'],
  ['CWE-95', 'code-injection'],
  ['CWE-89', 'sql-injection'],
  ['CWE-943', 'nosql-injection'],
  ['CWE-79', 'xss'],
  ['CWE-918', 'ssrf'],
  ['CWE-22', 'path-traversal'],
  ['CWE-78', 'command-injection'],
  ['CWE-77', 'command-injection'],
  ['CWE-601', 'open-redirect'],
  ['CWE-502', 'insecure-deserialization'],
  ['CWE-352', 'csrf'],
  ['CWE-639', 'idor'],
  ['CWE-306', 'missing-authentication'],
  ['CWE-862', 'missing-authorization'],
  ['CWE-285', 'missing-authorization'],
  ['CWE-269', 'privilege-escalation'],
  ['CWE-915', 'mass-assignment'],
  ['CWE-307', 'missing-rate-limiting'],
  ['CWE-798', 'hardcoded-secret'],
  ['CWE-259', 'hardcoded-secret'],
  ['CWE-942', 'permissive-cors'],
  ['CWE-1004', 'insecure-cookie'],
  ['CWE-614', 'insecure-cookie'],
  ['CWE-209', 'error-info-leak'],
  ['CWE-295', 'tls-misconfiguration'],
  ['CWE-613', 'session-expiry'],
  ['CWE-347', 'jwt-misconfiguration'],
  ['CWE-693', 'security-misconfiguration'],
  ['CWE-16', 'security-misconfiguration'],
  ['CWE-1104', 'vulnerable-dependency'],
  ['CWE-1395', 'vulnerable-dependency'],
  ['CWE-829', 'malicious-dependency'],
  ['CWE-1333', 'redos'],
  ['CWE-117', 'log-injection'],
  ['CWE-256', 'plaintext-password'],
  ['CWE-522', 'plaintext-password'],
  ['CWE-916', 'plaintext-password'],
  ['CWE-384', 'session-fixation'],
  ['CWE-521', 'weak-password-policy'],
  ['CWE-204', 'user-enumeration'],
  ['CWE-319', 'insecure-transport'],
  ['CWE-312', 'sensitive-data-storage'],
]);

// Fallback when a finding has no CWE (common for LLM drafts) or an unmapped CWE.
// Order matters: specific families before generic ones.
const TEXT_CATEGORIES = [
  ['open-redirect', /open[ -]?redirect|unvalidated redirect|request-controlled destination/i],
  ['sql-injection', /\bsql injection\b|sql query built|raw sql/i],
  ['nosql-injection', /\bnosql\b|\$where\b|mongo(?:se)? query receives request/i],
  ['code-injection', /\beval\s*\(|code injection|server[- ]side js injection|vm\.runincontext|safeEval/i],
  ['command-injection', /command injection|shell command|os command/i],
  ['xss', /\bxss\b|cross-site scripting|raw html rendering|dangerouslysetinnerhtml|rendered into html/i],
  ['path-traversal', /path traversal|directory traversal|filesystem path controlled|path controlled by request/i],
  ['ssrf', /\bssrf\b|server[- ]side request forgery|request uses user-controlled url/i],
  ['csrf', /\bcsrf\b|cross-site request forgery/i],
  ['idor', /\bidor\b|insecure direct object|possible idor/i],
  ['missing-rate-limiting', /rate limit|rate-limit|brute force|account lockout/i],
  ['missing-authentication', /without authentication|missing authentication|unprotected admin|unauthenticated/i],
  ['missing-authorization', /missing function-level|missing authorization|not.*admin role|requires? admin/i],
  ['privilege-escalation', /attacker-controlled role|privilege escalation|self-register.*admin/i],
  ['mass-assignment', /mass assignment|privilege fields accepted/i],
  ['permissive-cors', /permissive cors|cors.*any origin|reflects every.*origin/i],
  ['insecure-cookie', /session cookie missing|cookie set without|missing httponly|insecure cookie/i],
  ['hardcoded-secret', /hardcoded secret|hardcoded credential|committed \.env|secret.*hardcoded|hardcoded.*secret/i],
  ['security-misconfiguration', /no security headers|missing security headers|helmet/i],
  ['error-info-leak', /stack trace|error message.*client|exposes? err/i],
  ['log-injection', /log injection|unsanitized.*log/i],
  ['session-fixation', /session fixation|session id.*not regenerated|regenerate.*session/i],
  ['weak-password-policy', /weak password|password policy|password regex/i],
  ['user-enumeration', /user enumeration|account enumeration|invalid username.*invalid password/i],
  ['plaintext-password', /plaintext password|password.*plain ?text|unhashed password|password hash/i],
  ['sensitive-data-storage', /sensitive data.*plain|unencrypted.*bank|bank.*unencrypted|cleartext.*storage/i],
  ['insecure-transport', /plain http|insecure http|http instead of https|not.*https/i],
  ['redos', /\bredos\b|catastrophic backtracking|regular expression denial/i],
  ['vulnerable-dependency', /vulnerable dependenc|outdated package|known vulnerabilit/i],
  ['malicious-dependency', /typosquat|slopsquat|does not exist on npm|install scripts/i],
];

export function normalizeRelPath(file) {
  return String(file ?? '')
    .replace(/\\/g, '/')
    .replace(/^(?:\.\/|\/)+/, '')
    .replace(/\/+/g, '/')
    .replace(/\/$/, '')
    .toLowerCase();
}

export function normalizeCwe(value) {
  if (value === null || value === undefined) return null;
  const match = String(value).match(/CWE[-_ ]?(\d{1,5})/i);
  if (match) return `CWE-${Number.parseInt(match[1], 10)}`;
  if (/^\d{1,5}$/.test(String(value).trim())) return `CWE-${Number.parseInt(value, 10)}`;
  return null;
}

/** Infer the benchmark category for a confirmed finding. */
export function inferFindingCategory(finding) {
  const sources = String(finding?.source ?? '')
    .toLowerCase()
    .split(/\s*\+\s*/)
    .map((item) => item.trim());
  if (sources.some((source) => source === 'osv-scanner' || source === 'osv')) {
    return 'vulnerable-dependency';
  }

  const cwe = normalizeCwe(finding?.cwe);
  if (cwe && CWE_CATEGORIES.has(cwe)) return CWE_CATEGORIES.get(cwe);

  const text = `${finding?.title ?? ''} ${finding?.explanation ?? ''} ${finding?.evidence ?? ''}`;
  for (const [category, pattern] of TEXT_CATEGORIES) {
    if (pattern.test(text)) return category;
  }
  return 'uncategorized';
}

/** Distance in lines between a finding range and an expected range (0 when overlapping). */
export function lineDistance(expected, finding) {
  const findingStart = Number.isInteger(finding?.lineStart) && finding.lineStart > 0 ? finding.lineStart : null;
  if (findingStart === null) return Infinity;
  const findingEnd =
    Number.isInteger(finding?.lineEnd) && finding.lineEnd >= findingStart ? finding.lineEnd : findingStart;

  const expectedStart = Number.isInteger(expected?.lineStart) ? expected.lineStart : null;
  if (expectedStart === null) return 0;
  const expectedEnd =
    Number.isInteger(expected?.lineEnd) && expected.lineEnd >= expectedStart ? expected.lineEnd : expectedStart;

  if (findingEnd < expectedStart) return expectedStart - findingEnd;
  if (findingStart > expectedEnd) return findingStart - expectedEnd;
  return 0;
}

/**
 * Region-coverage matching: same file, same category, and line distance within
 * the entry's tolerance.
 *
 * An expected entry describes a known issue region. Every confirmed finding
 * inside at least one region is a true positive (even when several advisories
 * live in the same manifest block), and a region is covered when at least one
 * finding falls inside it. For display, each matched finding is paired with its
 * nearest eligible expected entry.
 */
export function matchFindings(expectedEntries, findings, { defaultTolerance = DEFAULT_LINE_TOLERANCE } = {}) {
  const eligibleByFinding = new Map();
  const coveredExpected = new Set();

  for (let expectedIndex = 0; expectedIndex < expectedEntries.length; expectedIndex += 1) {
    const expected = expectedEntries[expectedIndex];
    const baseTolerance = Number.isFinite(expected.lineTolerance)
      ? expected.lineTolerance
      : defaultTolerance;
    const tolerance = Number.isFinite(baseTolerance) ? Math.max(0, baseTolerance) : DEFAULT_LINE_TOLERANCE;
    const expectedFile = normalizeRelPath(expected.file);
    for (let findingIndex = 0; findingIndex < findings.length; findingIndex += 1) {
      const finding = findings[findingIndex];
      if (normalizeRelPath(finding.file) !== expectedFile) continue;
      if (inferFindingCategory(finding) !== expected.category) continue;
      const distance = lineDistance(expected, finding);
      if (!Number.isFinite(distance) || distance > tolerance) continue;
      coveredExpected.add(expectedIndex);
      if (!eligibleByFinding.has(findingIndex)) eligibleByFinding.set(findingIndex, []);
      eligibleByFinding.get(findingIndex).push({ expectedIndex, distance, tolerance });
    }
  }

  const pairs = [];
  for (const [findingIndex, candidates] of [...eligibleByFinding.entries()].sort((a, b) => a[0] - b[0])) {
    candidates.sort((a, b) => a.distance - b.distance || a.expectedIndex - b.expectedIndex);
    const nearest = candidates[0];
    const expected = expectedEntries[nearest.expectedIndex];
    pairs.push({
      expected,
      finding: findings[findingIndex],
      expectedIndex: nearest.expectedIndex,
      findingIndex,
      category: expected.category,
      distance: nearest.distance,
      tolerance: nearest.tolerance,
    });
  }
  pairs.sort((a, b) => a.expectedIndex - b.expectedIndex || a.findingIndex - b.findingIndex);

  return {
    pairs,
    coveredExpected: expectedEntries.filter((_, index) => coveredExpected.has(index)),
    uncoveredExpected: expectedEntries.filter((_, index) => !coveredExpected.has(index)),
    unmatchedFindings: findings.filter((_, index) => !eligibleByFinding.has(index)),
  };
}

export function computeMetrics(expectedEntries, findings, match) {
  const tp = match.pairs.length; // confirmed findings inside at least one known region
  const fp = findings.length - tp;
  const covered = match.coveredExpected.length;
  const fn = expectedEntries.length - covered; // expected regions with no matching finding
  const precision = findings.length > 0 ? tp / findings.length : expectedEntries.length === 0 ? 1 : 0;
  const recall = expectedEntries.length > 0 ? covered / expectedEntries.length : 1;
  return { tp, fp, fn, covered, precision, recall };
}

export function categoryBreakdown(expectedEntries, findings, match) {
  const categories = new Map();
  const ensure = (category) => {
    if (!categories.has(category)) {
      categories.set(category, { category, expected: 0, covered: 0, tp: 0, fn: 0, findings: 0, fp: 0 });
    }
    return categories.get(category);
  };

  for (const expected of expectedEntries) ensure(expected.category ?? 'uncategorized').expected += 1;
  for (const finding of findings) ensure(inferFindingCategory(finding)).findings += 1;
  for (const expected of match.coveredExpected) ensure(expected.category ?? 'uncategorized').covered += 1;
  for (const pair of match.pairs) ensure(pair.category).tp += 1;
  for (const row of categories.values()) {
    row.fn = row.expected - row.covered;
    row.fp = row.findings - row.tp;
  }

  return [...categories.values()].sort(
    (a, b) =>
      b.expected - a.expected ||
      b.findings - a.findings ||
      a.category.localeCompare(b.category),
  );
}

export function formatPercent(value) {
  if (!Number.isFinite(value)) return 'n/a';
  return `${(value * 100).toFixed(1)}%`;
}

function escapeCell(value) {
  return String(value ?? '')
    .replace(/\r?\n/g, ' ')
    .replace(/\|/g, '\\|')
    .replace(/\s+/g, ' ')
    .trim();
}

function location(finding) {
  if (!finding.lineStart) return finding.file;
  return finding.lineEnd && finding.lineEnd !== finding.lineStart
    ? `${finding.file}:${finding.lineStart}-${finding.lineEnd}`
    : `${finding.file}:${finding.lineStart}`;
}

export function formatDuration(durationMs) {
  const seconds = Math.max(0, durationMs) / 1000;
  if (seconds < 60) return `${seconds.toFixed(2)} s`;
  const minutes = Math.floor(seconds / 60);
  return `${seconds.toFixed(1)} s (${minutes}m ${Math.round(seconds - minutes * 60)}s)`;
}

export function renderRunMarkdown({
  target,
  expected,
  findings,
  confirmed,
  rejected = [],
  match,
  metrics,
  scan,
  durationMs,
  generatedAt = new Date(),
}) {
  const timestamp = generatedAt instanceof Date ? generatedAt.toISOString() : String(generatedAt);
  const source = target.source ?? {};
  const sourceLabel =
    source.type === 'local'
      ? `local \`${source.path}\``
      : `${source.url}${source.branch ? ` (branch \`${source.branch}\`)` : ''}`;

  const scannerEntries = Object.entries(scan?.scanners ?? {});
  const scannerLabel =
    scannerEntries.length > 0
      ? scannerEntries
          .map(([name, info]) => `${name} ${info.status}${info.version ? ` ${info.version}` : ''}`)
          .join(', ')
      : 'none recorded';
  const llm = scan?.llm;
  const llmLabel = llm?.available
    ? `available (\`${llm.model}\`)`
    : `unavailable${llm?.reason ? ` (${escapeCell(llm.reason)})` : ''}`;

  const lines = [];
  lines.push(`## ${target.name ?? target.id} (\`${target.id}\`) — ${timestamp}`);
  lines.push('');
  lines.push(`- **Source:** ${sourceLabel}`);
  if (target.source?.verifiedCommit) lines.push(`- **Expected list verified at commit:** \`${target.source.verifiedCommit}\``);
  lines.push(`- **Scan ID:** \`${scan?.id ?? 'unknown'}\``);
  lines.push(`- **LLM:** ${llmLabel}`);
  lines.push(`- **Scanners:** ${escapeCell(scannerLabel)}`);
  lines.push(
    `- **Findings:** ${confirmed.length} confirmed, ${rejected.length} rejected (ground truth entries: ${expected.length})`,
  );
  lines.push(
    '- **Matching rule:** same file, same category, line within the entry tolerance. An expected entry is a known issue region: every confirmed finding inside a region is a TP, and a region is covered when at least one finding falls inside it. Uncovered entries are FN; findings outside every region are FP.',
  );
  lines.push('');

  lines.push('| Metric | Value |');
  lines.push('| --- | ---: |');
  lines.push(`| Expected issues (regions) | ${expected.length} |`);
  lines.push(`| Covered expected issues | ${metrics.covered} |`);
  lines.push(`| Confirmed findings | ${confirmed.length} |`);
  lines.push(`| True positives (TP findings) | ${metrics.tp} |`);
  lines.push(`| False positives (FP findings) | ${metrics.fp} |`);
  lines.push(`| False negatives (FN regions) | ${metrics.fn} |`);
  lines.push(`| Precision | ${formatPercent(metrics.precision)} (${metrics.tp}/${confirmed.length || (expected.length === 0 ? 1 : 0)}) |`);
  lines.push(`| Recall | ${formatPercent(metrics.recall)} (${metrics.covered}/${expected.length}) |`);
  lines.push(`| Scan time | ${formatDuration(durationMs)} |`);
  lines.push('');

  lines.push('### Per-category breakdown');
  lines.push('');
  lines.push('| Category | Expected | Covered | FN | Findings | TP | FP | Recall |');
  lines.push('| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |');
  const rows = categoryBreakdown(expected, confirmed, match);
  for (const row of rows) {
    const recall = row.expected > 0 ? formatPercent(row.covered / row.expected) : 'n/a';
    lines.push(
      `| ${escapeCell(row.category)} | ${row.expected} | ${row.covered} | ${row.fn} | ${row.findings} | ${row.tp} | ${row.fp} | ${recall} |`,
    );
  }
  lines.push(
    `| **Total** | ${expected.length} | ${metrics.covered} | ${metrics.fn} | ${confirmed.length} | ${metrics.tp} | ${metrics.fp} | ${formatPercent(metrics.recall)} |`,
  );
  lines.push('');

  lines.push('### Matched findings (TP)');
  lines.push('');
  if (match.pairs.length === 0) {
    lines.push('_None._');
  } else {
    lines.push('| Nearest expected region | Finding location | Category | Line distance |');
    lines.push('| --- | --- | --- | ---: |');
    for (const pair of match.pairs) {
      lines.push(
        `| \`${escapeCell(pair.expected.id)}\` | \`${escapeCell(location(pair.finding))}\` | ${escapeCell(pair.category)} | ${pair.distance} |`,
      );
    }
  }
  lines.push('');

  lines.push('### Missed expected issues (FN)');
  lines.push('');
  if (match.uncoveredExpected.length === 0) {
    lines.push('_None._');
  } else {
    lines.push('| Expected | Location | Category | Description |');
    lines.push('| --- | --- | --- | --- |');
    for (const entry of match.uncoveredExpected) {
      const span =
        entry.lineStart == null
          ? entry.file
          : entry.lineEnd && entry.lineEnd !== entry.lineStart
            ? `${entry.file}:${entry.lineStart}-${entry.lineEnd}`
            : `${entry.file}:${entry.lineStart}`;
      lines.push(
        `| \`${escapeCell(entry.id)}\`${entry.verified === false ? ' (unverified)' : ''} | \`${escapeCell(span)}\` | ${escapeCell(entry.category)} | ${escapeCell(entry.description)} |`,
      );
    }
  }
  lines.push('');

  lines.push('### Unmatched confirmed findings (FP)');
  lines.push('');
  if (match.unmatchedFindings.length === 0) {
    lines.push('_None._');
  } else {
    lines.push('| Location | CWE | Category | Source | Title |');
    lines.push('| --- | --- | --- | --- | --- |');
    for (const finding of match.unmatchedFindings) {
      lines.push(
        `| \`${escapeCell(location(finding))}\` | ${escapeCell(finding.cwe ?? '—')} | ${escapeCell(inferFindingCategory(finding))} | ${escapeCell(finding.source ?? '—')} | ${escapeCell(finding.title ?? finding.explanation ?? '')} |`,
      );
    }
  }
  lines.push('');
  return lines.join('\n');
}

/** Load a benchmark target and its expected list from a directory. */
export async function loadTarget(targetDir) {
  const dir = path.resolve(targetDir);
  const target = JSON.parse(await fs.readFile(path.join(dir, 'target.json'), 'utf8'));
  if (!target.id || !/^[a-z0-9][a-z0-9-]*$/.test(target.id)) {
    throw new Error(`Invalid target id in ${path.join(dir, 'target.json')}`);
  }
  if (!target.source || !target.source.type) {
    throw new Error(`Target ${target.id} is missing source.type`);
  }
  const expectedFile = target.expected ?? 'expected.json';
  const expectedDoc = JSON.parse(await fs.readFile(path.join(dir, expectedFile), 'utf8'));
  const entries = expectedDoc.entries;
  if (!Array.isArray(entries)) throw new Error(`Target ${target.id}: ${expectedFile} has no entries array`);

  const seen = new Set();
  for (const entry of entries) {
    if (!entry.id || typeof entry.id !== 'string') throw new Error(`Target ${target.id}: expected entry missing id`);
    if (seen.has(entry.id)) throw new Error(`Target ${target.id}: duplicate expected id ${entry.id}`);
    seen.add(entry.id);
    if (!entry.file || !entry.category) {
      throw new Error(`Target ${target.id}: expected entry ${entry.id} needs file and category`);
    }
    if (!Number.isInteger(entry.lineStart) && entry.lineStart !== null) {
      throw new Error(`Target ${target.id}: expected entry ${entry.id} has invalid lineStart`);
    }
    if (entry.lineEnd !== null && entry.lineEnd !== undefined && !Number.isInteger(entry.lineEnd)) {
      throw new Error(`Target ${target.id}: expected entry ${entry.id} has invalid lineEnd`);
    }
    if (
      Number.isInteger(entry.lineStart) &&
      Number.isInteger(entry.lineEnd) &&
      entry.lineEnd < entry.lineStart
    ) {
      throw new Error(`Target ${target.id}: expected entry ${entry.id} has lineEnd < lineStart`);
    }
  }

  return {
    dir,
    target,
    expectedDoc,
    entries,
    lineTolerance: Number.isFinite(target.lineTolerance)
      ? target.lineTolerance
      : Number.isFinite(expectedDoc.lineTolerance)
        ? expectedDoc.lineTolerance
        : DEFAULT_LINE_TOLERANCE,
  };
}
