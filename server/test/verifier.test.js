import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { RepoIndex } from '../ingest/file-index.js';
import { parseRepository } from '../parsers/ast.js';
import { pickExploitScenario, run as runVerifier } from '../agents/verifier.js';
import { finalizeFinding } from '../schema.js';

const here = path.dirname(fileURLToPath(import.meta.url));
const fixture = path.join(here, 'fixtures', 'vulnerable-app');

function draft(overrides) {
  return finalizeFinding(
    {
      severity: 'high',
      confidence: 0.8,
      file: 'controllers/users.js',
      lineStart: 29,
      evidence: 'evidence',
      explanation: 'explanation',
      exploitScenario: 'scenario',
      title: 'Finding',
      ...overrides,
    },
    { source: overrides.source ?? 'test-agent' },
  );
}

async function buildContext(candidates, overrides = {}) {
  const content = new Map();
  for (const file of [
    'controllers/users.js',
    'routes/users.js',
    'routes/admin.js',
    'middleware/auth.js',
    'package.json',
    '.env.example',
  ]) {
    try {
      content.set(file, overrides[file] ?? (await fs.readFile(path.join(fixture, file), 'utf8')));
    } catch {
      content.set(file, '{"name":"fixture"}');
    }
  }
  for (const [file, text] of Object.entries(overrides)) content.set(file, text);
  const index = await RepoIndex.build(fixture);
  const attackSurface = await parseRepository(index, { includeTests: true });
  const progress = [];
  const patches = [];
  const context = {
    candidates,
    attackSurface,
    hasLlm: false,
    includeTests: true,
    signal: new AbortController().signal,
    index: { read: async (file) => content.get(file) ?? null },
    progress: (event) => progress.push(event),
    scanPatch: (patch) => patches.push(patch),
    progressEvents: progress,
    patches,
  };
  return context;
}

test('verifier confirms missing auth on a genuinely unprotected admin route', async () => {
  const context = await buildContext([
    draft({
      cwe: 'CWE-306',
      owasp: 'A01:2021',
      severity: 'critical',
      file: 'routes/admin.js',
      lineStart: 6,
      lineEnd: 9,
      title: 'Admin endpoint without authentication: GET /api/admin/users',
    }),
  ]);
  const result = await runVerifier(context);
  assert.equal(result.findings.length, 1);
  assert.equal(result.confirmed.length, 1);
  assert.equal(result.findings[0].status, 'confirmed');
  assert.match(result.findings[0].verification.reason, /no detected auth/i);
  assert.equal(context.patches[0].verification.candidates, 1);
});

test('verifier rejects a missing-auth claim on an authenticated route', async () => {
  const context = await buildContext([
    draft({
      cwe: 'CWE-306',
      file: 'routes/users.js',
      lineStart: 13,
      lineEnd: 13,
      title: 'Sensitive route without authentication: GET /api/users/:id',
    }),
  ]);
  const result = await runVerifier(context);
  assert.equal(result.confirmed.length, 0);
  assert.equal(result.rejected.length, 1);
  assert.equal(result.rejected[0].verification.by, 'deterministic');
  assert.match(result.rejected[0].verification.reason, /protected by/i);
});

test('verifier rejects a missing-auth claim with no matching route', async () => {
  const context = await buildContext([
    draft({
      cwe: 'CWE-306',
      file: 'controllers/users.js',
      lineStart: 1,
      title: 'Route without authentication',
    }),
  ]);
  const result = await runVerifier(context);
  assert.equal(result.confirmed.length, 0);
  assert.match(result.rejected[0].verification.reason, /No matching route/i);
});

test('verifier confirms SQL injection grounded by a source-to-sink trace', async () => {
  const context = await buildContext([
    draft({
      cwe: 'CWE-89',
      owasp: 'A03:2021',
      file: 'controllers/users.js',
      lineStart: 29,
      lineEnd: 31,
      title: 'SQL injection in user search',
    }),
  ]);
  const result = await runVerifier(context);
  assert.equal(result.confirmed.length, 1);
  assert.match(result.findings[0].verification.taint, /req\.query.*sql sink/);
});

test('verifier rejects injection candidates without a taint path when no LLM is available', async () => {
  const context = await buildContext([
    draft({
      cwe: 'CWE-89',
      file: 'middleware/auth.js',
      lineStart: 7,
      title: 'Possible SQL injection',
    }),
  ]);
  const result = await runVerifier(context);
  assert.equal(result.confirmed.length, 0);
  assert.equal(result.rejected[0].verification.by, 'heuristic');
  assert.match(result.rejected[0].verification.reason, /No request-input-to-sink/i);
});

test('verifier rejects committed .env.example values and placeholder secrets', async () => {
  const context = await buildContext([
    draft({
      cwe: 'CWE-798',
      file: '.env.example',
      lineStart: 1,
      source: 'secrets-agent',
      evidence: 'JWT_SECRET=replace-me',
      title: 'Hardcoded JWT secret',
    }),
    draft({
      cwe: 'CWE-798',
      file: 'controllers/users.js',
      lineStart: 7,
      source: 'gitleaks',
      evidence: 'apiKey = "example-api-key"',
      title: 'Hardcoded API key',
    }),
  ]);
  const result = await runVerifier(context);
  assert.equal(result.confirmed.length, 0);
  assert.equal(result.rejected.length, 2);
  assert.ok(result.rejected.some((finding) => /Template env file/i.test(finding.verification.reason)));
  assert.ok(result.rejected.some((finding) => /placeholder\/redaction/i.test(finding.verification.reason)));
});

test('verifier confirms advisory-backed dependency findings deterministically', async () => {
  const context = await buildContext([
    draft({
      cwe: 'CWE-1104',
      file: 'package.json',
      lineStart: 1,
      source: 'osv-scanner',
      title: 'Vulnerable dependency: lodash 4.17.15',
      evidence: 'lodash@4.17.15',
    }),
  ]);
  const result = await runVerifier(context);
  assert.equal(result.confirmed.length, 1);
  assert.equal(result.findings[0].verification.by, 'heuristic');
  assert.match(result.findings[0].verification.reason, /OSV advisory/i);
});

test('verifier rejects findings whose file cannot be read', async () => {
  const context = await buildContext([
    draft({
      cwe: 'CWE-79',
      file: 'missing/file.js',
      lineStart: 4,
      title: 'XSS',
    }),
  ]);
  const result = await runVerifier(context);
  assert.equal(result.confirmed.length, 0);
  assert.match(result.rejected[0].verification.reason, /not readable|missing/i);
});

test('verifier keeps substantive agent-authored exploit scenarios', () => {
  const authored =
    'An attacker runs a credential-stuffing list against the login endpoint without throttling, eventually finding valid accounts.';
  assert.equal(pickExploitScenario(authored, 'Attacker logs in.'), authored);
  assert.equal(pickExploitScenario('', 'Concrete LLM attack path with enough detail to stand on its own.'), 'Concrete LLM attack path with enough detail to stand on its own.');
  assert.equal(pickExploitScenario(null, null), null);
});

test('verifier rejects findings in test and fixture paths unless explicitly included', async () => {
  const context = await buildContext(
    [
      draft({
        cwe: 'CWE-798',
        file: 'test/fixtures/app/config.js',
        lineStart: 1,
        title: 'Hardcoded credential in fixture',
      }),
    ],
    { 'test/fixtures/app/config.js': "const apiKey = 'AKIAABCDEFGHIJKLMNOP';" },
  );
  context.includeTests = false;
  const result = await runVerifier(context);
  assert.equal(result.confirmed.length, 0);
  assert.match(result.rejected[0].verification.reason, /test\/example\/fixture/i);
});

test('verifier honours audit-ignore annotations for accepted local-only routes', async () => {
  const context = await buildContext(
    [
      draft({
        cwe: 'CWE-306',
        file: 'routes/admin.js',
        lineStart: 2,
        lineEnd: 2,
        title: 'Admin endpoint without authentication: GET /admin/users',
      }),
    ],
    {
      'routes/admin.js': "// audit-ignore: local-only control API\nrouter.get('/users', (req, res) => res.json([]));\n",
    },
  );
  const result = await runVerifier(context);
  assert.equal(result.confirmed.length, 0);
  assert.match(result.rejected[0].verification.reason, /Suppressed by audit-ignore: local-only control API/i);
});

test('verifier progress reports final confirmed/rejected counts', async () => {
  const context = await buildContext([
    draft({ cwe: 'CWE-306', file: 'routes/admin.js', lineStart: 6, title: 'Admin auth bypass' }),
    draft({ cwe: 'CWE-306', file: 'routes/users.js', lineStart: 13, title: 'False missing auth' }),
  ]);
  await runVerifier(context);
  const done = context.progressEvents.find((event) => event.status === 'done');
  assert.match(done.message, /1 confirmed, 1 rejected/);
});

test('verifier produces a structured trace for confirmed SQL injection', async () => {
  const context = await buildContext([
    draft({
      cwe: 'CWE-89',
      owasp: 'A03:2021',
      severity: 'high',
      file: 'controllers/users.js',
      lineStart: 29,
      lineEnd: 31,
      title: 'SQL injection in user search',
    }),
  ]);
  const result = await runVerifier(context);
  assert.equal(result.confirmed.length, 1);
  const finding = result.findings[0];
  assert.ok(finding.verification.trace, 'verification should include a trace');
  const { trace } = finding.verification;
  // Trace should have steps or at least a source/sink
  assert.ok(
    trace.steps.length > 0 || trace.source || trace.sink,
    'trace should have steps, source, or sink',
  );
  // Every step should have file and line
  for (const step of trace.steps) {
    assert.ok(step.file, 'step should have a file');
    assert.ok(Number.isInteger(step.line) && step.line > 0, 'step should have a positive line number');
  }
  if (trace.source) {
    assert.ok(trace.source.file, 'source should have a file');
    assert.ok(Number.isInteger(trace.source.line) && trace.source.line > 0, 'source should have a positive line');
  }
  if (trace.sink) {
    assert.ok(trace.sink.file, 'sink should have a file');
    assert.ok(Number.isInteger(trace.sink.line) && trace.sink.line > 0, 'sink should have a positive line');
  }
});

test('verifier produces a structured trace for confirmed missing-auth', async () => {
  const context = await buildContext([
    draft({
      cwe: 'CWE-306',
      severity: 'critical',
      file: 'routes/admin.js',
      lineStart: 6,
      lineEnd: 9,
      title: 'Admin endpoint without authentication: GET /api/admin/users',
    }),
  ]);
  const result = await runVerifier(context);
  assert.equal(result.confirmed.length, 1);
  const finding = result.findings[0];
  assert.ok(finding.verification.trace, 'verification should include a trace');
  const { trace } = finding.verification;
  // For auth findings, the trace should reference the route
  assert.ok(
    trace.steps.length > 0 || trace.source || trace.sink,
    'trace should have steps, source, or sink',
  );
});

test('verifier produces a structured trace for rejected findings', async () => {
  const context = await buildContext([
    draft({
      cwe: 'CWE-306',
      file: 'routes/users.js',
      lineStart: 13,
      lineEnd: 13,
      title: 'Sensitive route without authentication: GET /api/users/:id',
    }),
  ]);
  const result = await runVerifier(context);
  assert.equal(result.rejected.length, 1);
  const finding = result.rejected[0];
  assert.ok(finding.verification.trace, 'rejected findings should also include a trace');
  const { trace } = finding.verification;
  assert.ok(
    trace.steps.length > 0 || trace.source || trace.sink,
    'trace should have steps, source, or sink',
  );
});

test('verifier trace steps are sorted by line number', async () => {
  const context = await buildContext([
    draft({
      cwe: 'CWE-89',
      file: 'controllers/users.js',
      lineStart: 29,
      lineEnd: 31,
      title: 'SQL injection in user search',
    }),
  ]);
  const result = await runVerifier(context);
  const finding = result.findings[0];
  const lines = finding.verification.trace.steps.map((step) => step.line);
  for (let i = 1; i < lines.length; i += 1) {
    assert.ok(lines[i] >= lines[i - 1], `trace steps should be sorted by line: ${lines[i]} >= ${lines[i - 1]}`);
  }
});
