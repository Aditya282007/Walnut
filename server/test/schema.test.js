import assert from 'node:assert/strict';
import test from 'node:test';
import {
  FindingsQuerySchema,
  UrlScanRequestSchema,
  dedupeFindings,
  finalizeFinding,
  normalizeConfidence,
  normalizeCwe,
  normalizeGitHubUrl,
  normalizeLine,
  normalizeOwasp,
  normalizeSeverity,
  sortFindings,
} from '../schema.js';
import { redactEvidence, redactSecret, isWithin } from '../utils.js';
import path from 'node:path';

test('normalizeCwe accepts aliases, numbers and prefixed values', () => {
  assert.equal(normalizeCwe('CWE-89'), 'CWE-89');
  assert.equal(normalizeCwe('cwe 79'), 'CWE-79');
  assert.equal(normalizeCwe(942), 'CWE-942');
  assert.equal(normalizeCwe('hardcoded'), 'CWE-798');
  assert.equal(normalizeCwe('not-a-cwe'), null);
  assert.equal(normalizeCwe(null), null);
});

test('normalizeOwasp produces the canonical year format', () => {
  assert.equal(normalizeOwasp('A1'), 'A01:2021');
  assert.equal(normalizeOwasp('A01:2021'), 'A01:2021');
  assert.equal(normalizeOwasp('A10 2021'), 'A10:2021');
  assert.equal(normalizeOwasp('nope'), null);
});

test('normalizeSeverity and confidence clamp untrusted values', () => {
  assert.equal(normalizeSeverity('CRITICAL'), 'critical');
  assert.equal(normalizeSeverity('warning'), 'medium');
  assert.equal(normalizeSeverity(undefined), 'medium');
  assert.equal(normalizeConfidence('0.8'), 0.8);
  assert.equal(normalizeConfidence(82), 0.82);
  assert.equal(normalizeConfidence(500), 1);
  assert.equal(normalizeConfidence('nope'), 0.5);
  assert.equal(normalizeLine('line 42'), 42);
  assert.equal(normalizeLine(-3), null);
});

test('finalizeFinding normalizes paths, lines and defaults', () => {
  const finding = finalizeFinding(
    {
      cwe: '79',
      owasp: 'A03',
      severity: 'high',
      confidence: 0.55,
      file: './routes\\users.js',
      lineStart: '10',
      lineEnd: '8',
      evidence: 'x',
      title: 'Reflected XSS',
    },
    { source: 'test-agent' },
  );
  assert.equal(finding.file, 'routes/users.js');
  assert.equal(finding.cwe, 'CWE-79');
  assert.equal(finding.owasp, 'A03:2021');
  assert.equal(finding.confidence, 0.55);
  assert.equal(finding.lineStart, 10);
  assert.equal(finding.lineEnd, 10);
  assert.equal(finding.status, 'candidate');
  assert.equal(finding.source, 'test-agent');
});

test('dedupe keeps nearby distinct routes separate (regression)', () => {
  const base = {
    file: 'routes/users.js',
    cwe: 'CWE-306',
    severity: 'medium',
    confidence: 0.7,
    evidence: 'router.get(...)',
    status: 'candidate',
  };
  const findings = dedupeFindings([
    {
      ...base,
      id: 'search',
      source: 'auth-agent',
      lineStart: 16,
      lineEnd: 16,
      title: 'Sensitive route without authentication: GET /api/users/search',
    },
    {
      ...base,
      id: 'documents',
      source: 'auth-agent',
      lineStart: 18,
      lineEnd: 18,
      title: 'Sensitive route without authentication: GET /api/users/documents/:name',
    },
  ]);
  assert.equal(findings.length, 2);
  assert.deepEqual(findings.map((finding) => finding.id).sort(), ['documents', 'search']);
});

test('dedupe merges scanner and agent findings at the same location', () => {
  const findings = dedupeFindings([
    {
      id: 'scanner',
      source: 'semgrep',
      cwe: 'CWE-89',
      severity: 'high',
      confidence: 0.6,
      file: 'controllers/users.js',
      lineStart: 29,
      lineEnd: 31,
      evidence: 'short',
      explanation: '',
      exploitScenario: '',
      title: 'SQL injection',
      status: 'candidate',
    },
    {
      id: 'agent',
      source: 'injection-agent',
      cwe: 'CWE-89',
      severity: 'critical',
      confidence: 0.9,
      file: 'controllers/users.js',
      lineStart: 30,
      lineEnd: 30,
      evidence: 'longer evidence from the agent',
      explanation: 'agent explanation',
      exploitScenario: 'agent scenario',
      title: 'SQL injection',
      status: 'confirmed',
    },
  ]);
  assert.equal(findings.length, 1);
  assert.equal(findings[0].severity, 'critical');
  assert.equal(findings[0].confidence, 0.9);
  assert.equal(findings[0].source, 'semgrep + injection-agent');
  assert.equal(findings[0].status, 'confirmed');
  assert.match(findings[0].evidence, /agent/);
});

test('dedupe merges a nearby same-family finding when one side lacks a CWE', () => {
  const findings = dedupeFindings([
    {
      id: 'deterministic',
      source: 'injection-agent',
      cwe: 'CWE-601',
      severity: 'medium',
      confidence: 0.8,
      file: 'app/routes/index.js',
      lineStart: 72,
      lineEnd: 72,
      evidence: 'res.redirect(req.query.url)',
      explanation: 'Request input reaches an open-redirect sink.',
      title: 'Open redirect via request-controlled destination',
      status: 'candidate',
    },
    {
      id: 'llm-draft',
      source: 'injection-agent',
      cwe: null,
      severity: 'medium',
      confidence: 0.7,
      file: 'app/routes/index.js',
      lineStart: 70,
      lineEnd: 70,
      evidence: 'app.get("/learn", (req, res) => res.redirect(req.query.url))',
      explanation: 'The learn route uses req.query.url for redirection without validation.',
      title: 'Open redirect in the learn route',
      status: 'candidate',
    },
  ]);
  assert.equal(findings.length, 1);
  assert.equal(findings[0].id, 'deterministic');
  assert.equal(findings[0].cwe, 'CWE-601');
});

test('dedupe never merges findings with different CWEs', () => {
  const findings = dedupeFindings([
    {
      id: 'a',
      source: 'a',
      cwe: 'CWE-89',
      severity: 'high',
      confidence: 0.8,
      file: 'x.js',
      lineStart: 5,
      lineEnd: 5,
      evidence: '',
      explanation: '',
      exploitScenario: '',
      status: 'candidate',
    },
    {
      id: 'b',
      source: 'b',
      cwe: 'CWE-943',
      severity: 'high',
      confidence: 0.8,
      file: 'x.js',
      lineStart: 5,
      lineEnd: 5,
      evidence: '',
      explanation: '',
      exploitScenario: '',
      status: 'candidate',
    },
  ]);
  assert.equal(findings.length, 2);
});

test('sortFindings orders by severity then confidence', () => {
  const sorted = sortFindings([
    { severity: 'low', confidence: 0.9 },
    { severity: 'critical', confidence: 0.5 },
    { severity: 'high', confidence: 0.6 },
    { severity: 'high', confidence: 0.95 },
  ]);
  assert.deepEqual(
    sorted.map((finding) => `${finding.severity}:${finding.confidence}`),
    ['critical:0.5', 'high:0.95', 'high:0.6', 'low:0.9'],
  );
});

test('URL scan requests accept only public GitHub https URLs', () => {
  assert.equal(UrlScanRequestSchema.parse({ url: 'https://github.com/OWASP/NodeGoat' }).url, 'https://github.com/OWASP/NodeGoat');
  assert.equal(UrlScanRequestSchema.safeParse({ url: 'http://github.com/OWASP/NodeGoat' }).success, false);
  assert.equal(UrlScanRequestSchema.safeParse({ url: 'https://github.com/OWASP/NodeGoat?x=1' }).success, false);
  assert.equal(UrlScanRequestSchema.safeParse({ url: 'https://user@github.com/OWASP/NodeGoat' }).success, false);
  assert.equal(UrlScanRequestSchema.safeParse({ url: 'https://gitlab.com/OWASP/NodeGoat' }).success, false);
});

test('normalizeGitHubUrl accepts all valid URL forms', () => {
  const cases = [
    ['https://github.com/OWNER/repo', 'https://github.com/OWNER/repo', undefined],
    ['https://github.com/OWNER/repo/', 'https://github.com/OWNER/repo', undefined],
    ['https://github.com/OWNER/repo.git', 'https://github.com/OWNER/repo', undefined],
    ['https://www.github.com/OWNER/repo', 'https://github.com/OWNER/repo', undefined],
    ['https://github.com/OWNER/repo/tree/branch-name', 'https://github.com/OWNER/repo', 'branch-name'],
    ['github.com/OWNER/repo', 'https://github.com/OWNER/repo', undefined],
    ['github.com/OWNER/repo/', 'https://github.com/OWNER/repo', undefined],
  ];
  for (const [input, expectedUrl, expectedBranch] of cases) {
    const result = normalizeGitHubUrl(input);
    assert.equal(result.url, expectedUrl, `url for ${input}`);
    assert.equal(result.branch, expectedBranch, `branch for ${input}`);
  }
});

test('normalizeGitHubUrl rejects malicious inputs', () => {
  const bad = [
    '-https://github.com/OWNER/repo',            // leading dash (option injection)
    'file:///etc/passwd',                         // file scheme
    'ssh://git@github.com/OWNER/repo',           // ssh scheme
    'https://github.com/OWNER/repo;rm -rf /',    // shell metacharacters
    'https://github.com/OWNER/repo&&curl x',     // shell metacharacters
    'https://192.168.1.1/OWNER/repo',            // IP address host
    'https://localhost/OWNER/repo',              // localhost host
    'https://github.com/OWNER/repo/../../etc',   // traversal
    'a'.repeat(301),                              // too long
    'https://github.com/',                        // missing owner/repo
    'https://github.com/OWNER',                   // missing repo
    'not-a-url-at-all',                           // garbage
  ];
  for (const input of bad) {
    assert.throws(() => normalizeGitHubUrl(input), `should reject: ${input}`);
  }
});

test('findings query rejects unknown filters', () => {
  assert.equal(FindingsQuerySchema.safeParse({ severity: 'high', status: 'confirmed' }).success, true);
  assert.equal(FindingsQuerySchema.safeParse({ severity: 'urgent' }).success, false);
  assert.equal(FindingsQuerySchema.safeParse({ extra: true }).success, false);
});

test('redactEvidence removes credentials without destroying context', () => {
  const text = [
    'const password = "hunter2-super-secret";',
    'AWS_KEY=AKIAIOSFODNN7EXAMPLE',
    'GITHUB_TOKEN=ghp_abcdefghijklmnopqrstuvwxyz1234',
    'MONGO_URI=mongodb://user:pass@localhost/db',
    'safe line',
  ].join('\n');
  const redacted = redactEvidence(text);
  assert.doesNotMatch(redacted, /hunter2-super-secret/);
  assert.doesNotMatch(redacted, /AKIAIOSFODNN7EXAMPLE/);
  assert.doesNotMatch(redacted, /ghp_abcdefghijklmnopqrstuvwxyz1234/);
  assert.match(redacted, /safe line/);
  assert.equal(redactSecret('abc'), '******');
  assert.match(redactSecret('abcdefghijkl'), /^abcd\*+$/);
});

test('isWithin blocks traversal outside the root', () => {
  const root = path.resolve('C:/srv/repo');
  assert.equal(isWithin(root, path.join(root, 'src/app.js')), true);
  assert.equal(isWithin(root, path.resolve(root, '../secrets.env')), false);
});
