import assert from 'node:assert/strict';
import test from 'node:test';
import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  categoryBreakdown,
  computeMetrics,
  formatPercent,
  inferFindingCategory,
  lineDistance,
  loadTarget,
  matchFindings,
  normalizeRelPath,
  renderRunMarkdown,
} from '../../benchmarks/lib.js';

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const targetsDir = path.join(repoRoot, 'benchmarks', 'targets');

const finding = (overrides = {}) => ({
  id: overrides.id ?? 'f1',
  source: 'test-agent',
  cwe: null,
  owasp: null,
  severity: 'medium',
  confidence: 0.8,
  file: 'app/routes/index.js',
  lineStart: 10,
  lineEnd: 10,
  evidence: '',
  explanation: '',
  exploitScenario: '',
  status: 'confirmed',
  title: '',
  ...overrides,
});

test('benchmark targets all load and pass expected-list validation', async () => {
  const dirs = (await fs.readdir(targetsDir, { withFileTypes: true }))
    .filter((entry) => entry.isDirectory())
    .map((entry) => entry.name);
  assert.ok(dirs.includes('nodegoat'), 'nodegoat target must exist');
  assert.ok(dirs.includes('juice-shop'), 'juice-shop target must exist');
  assert.ok(dirs.includes('self'), 'self target must exist');

  for (const dir of dirs) {
    const loaded = await loadTarget(path.join(targetsDir, dir));
    assert.equal(loaded.target.id, dir);
    assert.ok(Array.isArray(loaded.entries));
    assert.ok(Number.isFinite(loaded.lineTolerance));
    const ids = new Set();
    for (const entry of loaded.entries) {
      assert.ok(entry.id);
      assert.ok(!ids.has(entry.id), `duplicate expected id ${entry.id}`);
      ids.add(entry.id);
      assert.ok(entry.file);
      assert.ok(entry.category);
      assert.equal(typeof entry.description, 'string');
      assert.ok(entry.description.length > 0);
      assert.ok(entry.cwe === null || /^CWE-\d+$/.test(entry.cwe));
    }
  }
});

test('local benchmark expected entries point at files in their fixtures', async () => {
  for (const id of ['vulnerable-app', 'registration-app']) {
    const loaded = await loadTarget(path.join(targetsDir, id));
    const root = path.resolve(repoRoot, loaded.target.source.path);
    for (const entry of loaded.entries) {
      const stat = await fs.stat(path.join(root, entry.file));
      assert.ok(stat.isFile(), `${id}: expected file missing: ${entry.file}`);
    }
  }
});

test('nodegoat expected list is independent of Walnut output and has the core categories', async () => {
  const loaded = await loadTarget(path.join(targetsDir, 'nodegoat'));
  const categories = new Set(loaded.entries.map((entry) => entry.category));
  for (const category of [
    'code-injection',
    'nosql-injection',
    'xss',
    'idor',
    'csrf',
    'open-redirect',
    'ssrf',
    'redos',
    'vulnerable-dependency',
    'hardcoded-secret',
  ]) {
    assert.ok(categories.has(category), `missing category ${category}`);
  }
  assert.ok(loaded.entries.every((entry) => entry.verified === true || entry.verified === false));
  assert.ok(loaded.entries.some((entry) => entry.id === 'nodegoat-eval-contributions' && entry.lineStart === 32));
});

test('inferFindingCategory maps CWEs, osv-scanner and text fallbacks', () => {
  assert.equal(inferFindingCategory(finding({ cwe: 'CWE-639' })), 'idor');
  assert.equal(inferFindingCategory(finding({ cwe: 'CWE-307' })), 'missing-rate-limiting');
  assert.equal(inferFindingCategory(finding({ cwe: 'CWE-601' })), 'open-redirect');
  assert.equal(inferFindingCategory(finding({ cwe: 'CWE-89' })), 'sql-injection');
  assert.equal(inferFindingCategory(finding({ cwe: 'CWE-943' })), 'nosql-injection');
  assert.equal(inferFindingCategory(finding({ cwe: 'CWE-798' })), 'hardcoded-secret');

  // osv-scanner advisories carry unrelated CWEs; they are still dependency findings.
  assert.equal(
    inferFindingCategory(finding({ source: 'osv-scanner', cwe: 'CWE-94', file: 'package.json' })),
    'vulnerable-dependency',
  );
  assert.equal(
    inferFindingCategory(finding({ source: 'gitleaks + secrets-agent', cwe: 'CWE-798' })),
    'hardcoded-secret',
  );

  assert.equal(
    inferFindingCategory(finding({ cwe: null, title: 'Open redirect via request-controlled destination' })),
    'open-redirect',
  );
  assert.equal(
    inferFindingCategory(finding({ cwe: null, title: 'Session cookie missing httpOnly, secure' })),
    'insecure-cookie',
  );
  assert.equal(
    inferFindingCategory(finding({ cwe: null, title: 'Mystery issue', explanation: 'nothing recognizable' })),
    'uncategorized',
  );
});

test('normalizeRelPath and lineDistance handle ranges and tolerances', () => {
  assert.equal(normalizeRelPath('./app\\routes\\index.js'), 'app/routes/index.js');
  assert.equal(normalizeRelPath('app/routes/index.js'), 'app/routes/index.js');

  const expected = { file: 'app/routes/index.js', lineStart: 10, lineEnd: 14 };
  assert.equal(lineDistance(expected, finding({ lineStart: 12, lineEnd: 12 })), 0);
  assert.equal(lineDistance(expected, finding({ lineStart: 16, lineEnd: 16 })), 2);
  assert.equal(lineDistance(expected, finding({ lineStart: 8, lineEnd: 8 })), 2);
  assert.equal(lineDistance(expected, finding({ lineStart: null, lineEnd: null })), Infinity);
});

test('matchFindings requires file, category and tolerance, with region coverage semantics', () => {
  const expected = [
    { id: 'idor', file: 'app/routes/allocations.js', lineStart: 16, lineEnd: 23, category: 'idor' },
    { id: 'redirect', file: 'app/routes/index.js', lineStart: 69, lineEnd: 73, category: 'open-redirect' },
    { id: 'deps', file: 'package.json', lineStart: 7, lineEnd: 63, category: 'vulnerable-dependency' },
  ];
  const findings = [
    finding({ id: 'a', file: './app\\routes\\index.js', lineStart: 70, cwe: 'CWE-601' }),
    finding({ id: 'b', file: 'app/routes/index.js', lineStart: 100, cwe: 'CWE-601' }),
    finding({ id: 'c', file: 'app/routes/allocations.js', lineStart: 36, cwe: 'CWE-639' }),
    finding({ id: 'd', source: 'osv-scanner', file: 'package.json', lineStart: 23, cwe: 'CWE-94' }),
    finding({ id: 'e', source: 'osv-scanner', file: 'package.json', lineStart: 42, cwe: 'CWE-1321' }),
    finding({ id: 'f', file: 'app/routes/index.js', lineStart: 70, cwe: 'CWE-307' }),
  ];

  const match = matchFindings(expected, findings, { defaultTolerance: 10 });
  assert.deepEqual(
    match.pairs.map((pair) => [pair.expected.id, pair.finding.id]),
    [
      ['redirect', 'a'],
      ['deps', 'd'],
      ['deps', 'e'],
    ],
  );
  assert.deepEqual(
    match.coveredExpected.map((entry) => entry.id),
    ['redirect', 'deps'],
  );
  assert.deepEqual(
    match.uncoveredExpected.map((entry) => entry.id),
    ['idor'],
  );
  assert.deepEqual(
    match.unmatchedFindings.map((entry) => entry.id),
    ['b', 'c', 'f'],
  );

  const metrics = computeMetrics(expected, findings, match);
  assert.deepEqual(metrics, { tp: 3, fp: 3, fn: 1, covered: 2, precision: 0.5, recall: 2 / 3 });
  assert.equal(formatPercent(metrics.precision), '50.0%');
});

test('matchFindings attaches each finding to its nearest eligible region and entry tolerance overrides default', () => {
  const expected = [
    { id: 'near', file: 'routes/a.js', lineStart: 50, lineEnd: 50, category: 'xss' },
    { id: 'far', file: 'routes/a.js', lineStart: 60, lineEnd: 60, category: 'xss', lineTolerance: 0 },
  ];
  const findings = [
    finding({ id: 'f1', file: 'routes/a.js', lineStart: 60, lineEnd: 60, cwe: 'CWE-79' }),
    finding({ id: 'f2', file: 'routes/a.js', lineStart: 61, lineEnd: 61, cwe: 'CWE-79' }),
  ];
  const match = matchFindings(expected, findings, { defaultTolerance: 15 });
  assert.deepEqual(
    match.pairs.map((pair) => [pair.expected.id, pair.finding.id]),
    [
      ['near', 'f2'],
      ['far', 'f1'],
    ],
  );
  assert.deepEqual(match.pairs.map((pair) => pair.distance), [11, 0]);

  // Entry-level tolerance 0 must override the wider default tolerance.
  const strict = matchFindings([expected[1]], [findings[1]], { defaultTolerance: 15 });
  assert.equal(strict.pairs.length, 0);
  assert.equal(strict.unmatchedFindings.length, 1);
  assert.equal(strict.uncoveredExpected.length, 1);
});

test('one finding can cover multiple overlapping regions of the same category', () => {
  const expected = [
    { id: 'route-a', file: 'routes/a.js', lineStart: 10, lineEnd: 12, category: 'xss' },
    { id: 'route-b', file: 'routes/a.js', lineStart: 12, lineEnd: 14, category: 'xss' },
  ];
  const findings = [finding({ id: 'f1', file: 'routes/a.js', lineStart: 12, lineEnd: 12, cwe: 'CWE-79' })];
  const match = matchFindings(expected, findings, { defaultTolerance: 2 });
  assert.equal(match.pairs.length, 1);
  assert.equal(match.pairs[0].expected.id, 'route-a');
  assert.deepEqual(match.coveredExpected.map((entry) => entry.id), ['route-a', 'route-b']);
  assert.equal(match.uncoveredExpected.length, 0);
  assert.deepEqual(computeMetrics(expected, findings, match), {
    tp: 1,
    fp: 0,
    fn: 0,
    covered: 2,
    precision: 1,
    recall: 1,
  });
});

test('computeMetrics and categoryBreakdown handle empty expected lists', () => {
  const expected = [];
  const findings = [finding({ id: 'fp', cwe: 'CWE-601' })];
  const match = matchFindings(expected, findings);
  const metrics = computeMetrics(expected, findings, match);
  assert.deepEqual(metrics, { tp: 0, fp: 1, fn: 0, covered: 0, precision: 0, recall: 1 });

  const rows = categoryBreakdown(expected, findings, match);
  assert.deepEqual(rows, [
    { category: 'open-redirect', expected: 0, covered: 0, tp: 0, fn: 0, findings: 1, fp: 1 },
  ]);

  const clean = computeMetrics([], [], matchFindings([], []));
  assert.equal(clean.precision, 1);
  assert.equal(clean.recall, 1);
});

test('renderRunMarkdown emits the summary, category table and detail sections', () => {
  const target = {
    id: 'demo',
    name: 'Demo Target',
    source: { type: 'github', url: 'https://github.com/example/demo', branch: 'main', verifiedCommit: 'abc123' },
  };
  const expected = [
    { id: 'exp-redirect', file: 'routes/index.js', lineStart: 69, lineEnd: 73, category: 'open-redirect', cwe: 'CWE-601', description: 'Open redirect', verified: true },
    { id: 'exp-xss', file: 'views/profile.js', lineStart: 10, lineEnd: 12, category: 'xss', cwe: 'CWE-79', description: 'Stored XSS', verified: false },
  ];
  const confirmed = [
    finding({ id: 'f1', file: 'routes/index.js', lineStart: 70, lineEnd: 70, cwe: 'CWE-601', title: 'Open redirect' }),
    finding({ id: 'f2', file: 'routes/other.js', lineStart: 5, lineEnd: 5, cwe: 'CWE-79', title: 'Some XSS' }),
  ];
  const match = matchFindings(expected, confirmed, { defaultTolerance: 5 });
  const metrics = computeMetrics(expected, confirmed, match);
  const markdown = renderRunMarkdown({
    target,
    expected,
    findings: confirmed,
    confirmed,
    rejected: [],
    match,
    metrics,
    scan: {
      id: 'scan_demo',
      llm: { available: true, model: 'test-model' },
      scanners: { semgrep: { status: 'ok', version: '1.2.3' } },
    },
    durationMs: 12500,
    generatedAt: new Date('2026-01-02T03:04:05.000Z'),
  });

  assert.match(markdown, /## Demo Target \(`demo`\) — 2026-01-02T03:04:05.000Z/);
  assert.match(markdown, /\| Expected issues \(regions\) \| 2 \|/);
  assert.match(markdown, /\| Covered expected issues \| 1 \|/);
  assert.match(markdown, /\| Confirmed findings \| 2 \|/);
  assert.match(markdown, /\| True positives \(TP findings\) \| 1 \|/);
  assert.match(markdown, /\| False positives \(FP findings\) \| 1 \|/);
  assert.match(markdown, /\| False negatives \(FN regions\) \| 1 \|/);
  assert.match(markdown, /\| Precision \| 50\.0% \(1\/2\) \|/);
  assert.match(markdown, /\| Recall \| 50\.0% \(1\/2\) \|/);
  assert.match(markdown, /\| Scan time \| 12\.50 s \|/);
  assert.match(markdown, /\| open-redirect \| 1 \| 1 \| 0 \| 1 \| 1 \| 0 \| 100\.0% \|/);
  assert.match(markdown, /\| xss \| 1 \| 0 \| 1 \| 1 \| 0 \| 1 \| 0\.0% \|/);
  assert.match(markdown, /exp-xss` \(unverified\)/);
  assert.match(markdown, /routes\/other\.js:5/);
});
