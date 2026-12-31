import assert from 'node:assert/strict';
import test from 'node:test';
import { run as runSecrets } from '../agents/secrets.js';

const content = [
  "const express = require('express');",
  "const session = require('express-session');",
  'const app = express();',
  '/*',
  'app.use(session({',
  '  cookie: { httpOnly: false }',
  '}));',
  '*/',
  'app.use(session({',
  '  cookie: { secure: false }',
  '}));',
  "// res.cookie('token', value, { httpOnly: false });",
  "// const apiKey = 'sk_live_abcdef123456789';",
  "app.get('/health', (req, res) => res.send('ok'));",
  '',
].join('\n');

function buildContext(source = content) {
  const files = [{ path: 'server.js' }];
  return {
    index: {
      files,
      read: async (file) => (file === 'server.js' ? source : null),
    },
    stack: {
      frameworks: ['express'],
      backend: 'express',
      auth: 'session',
      envFiles: [],
      manifests: [],
      securityPackages: [],
      missingControls: [],
    },
    attackSurface: { routeFiles: ['server.js'], routes: [] },
    scannerFindings: [],
    llmEnabled: false,
    signal: new AbortController().signal,
    progress: () => {},
  };
}

test('secrets agent ignores code patterns that only appear inside strings', async () => {
  const source = [
    "const express = require('express');",
    'const app = express();',
    'const note = "res.cookie(\'token\', value, { httpOnly: false })";',
    'const docs = "session cookie: { secure: false }";',
    "const example = 'origin: *';",
    '',
  ].join('\n');
  const findings = await runSecrets(buildContext(source));
  assert.equal(findings.filter((finding) => finding.cwe === 'CWE-1004').length, 0);
  assert.equal(findings.filter((finding) => finding.cwe === 'CWE-942').length, 0);
});

test('secrets agent recognises explicit security headers without helmet', async () => {
  const source = [
    "const express = require('express');",
    'const app = express();',
    'app.use((req, res, next) => {',
    "  res.setHeader('Content-Security-Policy', \"default-src 'self'\");",
    "  res.setHeader('X-Content-Type-Options', 'nosniff');",
    '  next();',
    '});',
    '',
  ].join('\n');
  const findings = await runSecrets(buildContext(source));
  assert.equal(findings.filter((finding) => finding.cwe === 'CWE-693').length, 0);
});

test('secrets agent ignores commented-out cookie and credential code', async () => {
  const findings = await runSecrets(buildContext());

  const cookieFindings = findings.filter((finding) => finding.cwe === 'CWE-1004');
  assert.equal(cookieFindings.length, 1, 'only the active session cookie block is reported');
  assert.equal(cookieFindings[0].lineStart, 10);
  assert.doesNotMatch(cookieFindings[0].evidence, /^\/\//);
  assert.equal(
    findings.filter((finding) => finding.title === 'Cookie set without HttpOnly').length,
    0,
    'commented-out res.cookie call must not be reported',
  );
  assert.equal(
    findings.filter((finding) => finding.cwe === 'CWE-798').length,
    0,
    'commented-out credential assignment must not be reported',
  );
});
