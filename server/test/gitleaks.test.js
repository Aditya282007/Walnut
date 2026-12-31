import assert from 'node:assert/strict';
import test from 'node:test';
import { gitleaksInternals } from '../scanners/gitleaks.js';

const { leakFilePath, shouldSkipLeak, buildLeakFinding } = gitleaksInternals;

test('leakFilePath normalizes absolute paths under repoRoot', () => {
  const repoRoot = 'C:\\Users\\aditya\\repo';
  assert.equal(
    leakFilePath({ File: 'C:\\Users\\aditya\\repo\\server.js' }, repoRoot),
    'server.js',
  );
  assert.equal(
    leakFilePath({ File: '/home/user/repo/app/routes/index.js' }, '/home/user/repo'),
    'app/routes/index.js',
  );
});

test('leakFilePath handles already-relative paths', () => {
  assert.equal(leakFilePath({ file: 'server.js' }, '/any/root'), 'server.js');
  assert.equal(leakFilePath({ file: './app/routes.js' }, '/root'), 'app/routes.js');
});

test('shouldSkipLeak excludes node_modules, .git, dist, build', () => {
  assert.equal(shouldSkipLeak('node_modules/pkg/index.js'), true);
  assert.equal(shouldSkipLeak('.git/config'), true);
  assert.equal(shouldSkipLeak('dist/bundle.js'), true);
  assert.equal(shouldSkipLeak('build/output.js'), true);
  assert.equal(shouldSkipLeak('src/server.js'), false);
  assert.equal(shouldSkipLeak('app/routes/index.js'), false);
});

test('buildLeakFinding creates a normalized finding', () => {
  const finding = buildLeakFinding(
    {
      RuleID: 'generic-secret',
      Tags: ['secret'],
      File: '/repo/.env',
      StartLine: 1,
      EndLine: 1,
      Match: 'SECRET=abc123',
      Description: 'A hardcoded secret',
    },
    '.env',
    0,
  );
  assert.equal(finding.cwe, 'CWE-798');
  assert.equal(finding.owasp, 'A07:2021');
  assert.equal(finding.severity, 'high');
  assert.equal(finding.file, '.env');
  assert.equal(finding.lineStart, 1);
  assert.equal(finding.lineEnd, 1);
  assert.equal(finding.source, 'gitleaks');
  assert.equal(finding.status, 'candidate');
  assert.match(finding.title, /Hardcoded secret/);
});

test('buildLeakFinding marks private-key rules as critical', () => {
  const finding = buildLeakFinding(
    {
      RuleID: 'private-key',
      Tags: [],
      File: '/repo/id_rsa',
      StartLine: 1,
      EndLine: 1,
      Match: '-----BEGIN RSA PRIVATE KEY-----',
    },
    'id_rsa',
    0,
  );
  assert.equal(finding.severity, 'critical');
});
