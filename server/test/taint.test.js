import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { RepoIndex } from '../ingest/file-index.js';
import { parseRepository } from '../parsers/ast.js';
import {
  analyzeTaint,
  findRouteForFinding,
  numberedWindow,
  sourceKindForFinding,
} from '../parsers/taint.js';

const here = path.dirname(fileURLToPath(import.meta.url));
const fixture = path.join(here, 'fixtures', 'vulnerable-app');

async function controllerCode() {
  return fs.readFile(path.join(fixture, 'controllers', 'users.js'), 'utf8');
}

test('sourceKindForFinding groups auth, config, dependency and code findings', () => {
  assert.equal(sourceKindForFinding({ cwe: 'CWE-306' }), 'auth');
  assert.equal(sourceKindForFinding({ cwe: 'CWE-942' }), 'config');
  assert.equal(sourceKindForFinding({ cwe: 'CWE-1104' }), 'dependency');
  assert.equal(sourceKindForFinding({ cwe: 'CWE-89' }), 'code');
});

test('numberedWindow pads and bounds content', () => {
  const window = numberedWindow('one\ntwo\nthree', 2, 1);
  assert.equal(window.from, 1);
  assert.equal(window.to, 3);
  assert.match(window.text, /1 \| one/);
  assert.match(window.text, /2 \| two/);
  assert.match(window.text, /3 \| three/);
  assert.equal(numberedWindow('', 1).text, '');
});

test('SQL injection: request query reaches a query sink', async () => {
  const content = await controllerCode();
  const taint = analyzeTaint({
    content,
    finding: { file: 'controllers/users.js', lineStart: 29, cwe: 'CWE-89' },
  });
  assert.equal(taint.sourceToSink, true);
  assert.equal(taint.hasSanitizerBetween, false);
  assert.equal(taint.sink.kind, 'sql');
  assert.equal(taint.closestSource.kind, 'query');
  assert.match(taint.trace, /req\.query.*sql sink/);
});

test('path traversal and SSRF sinks are detected', async () => {
  const content = await controllerCode();
  const traversal = analyzeTaint({
    content,
    finding: { file: 'controllers/users.js', lineStart: 39, cwe: 'CWE-22' },
  });
  assert.equal(traversal.sourceToSink, true);
  assert.equal(traversal.sink.kind, 'path-traversal');

  const ssrf = analyzeTaint({
    content,
    finding: { file: 'controllers/users.js', lineStart: 34, cwe: 'CWE-918' },
  });
  assert.equal(ssrf.sourceToSink, true);
  assert.equal(ssrf.sink.kind, 'ssrf');
});

test('parameterized query is reported as a sanitizer', () => {
  const content = [
    "app.get('/user', (req, res) => {",
    '  const id = req.query.id;',
    "  db.query('SELECT * FROM users WHERE id = ?', [id]);",
    '});',
  ].join('\n');
  const taint = analyzeTaint({
    content,
    finding: { file: 'app.js', lineStart: 3, cwe: 'CWE-89' },
  });
  assert.equal(taint.sourceToSink, true);
  assert.equal(taint.hasSanitizerBetween, true);
  assert.ok(taint.sanitizers.some((item) => item.name === 'parameterized-query'));
});

test('no request input near a sink means no source-to-sink path', () => {
  const content = [
    'function health() {',
    "  const result = db.query('SELECT 1');",
    '  return result;',
    '}',
  ].join('\n');
  const taint = analyzeTaint({
    content,
    finding: { file: 'health.js', lineStart: 2, cwe: 'CWE-89' },
  });
  assert.equal(taint.sourceToSink, false);
  assert.match(taint.trace, /no direct request-input flow/i);
});

test('findRouteForFinding anchors findings to the closest route definition', async () => {
  const index = await RepoIndex.build(fixture);
  const surface = await parseRepository(index, { includeTests: true });

  const search = findRouteForFinding(surface, 'routes/users.js', 16);
  assert.equal(search.method, 'GET');
  assert.equal(search.fullPath, '/api/users/search');

  const documents = findRouteForFinding(surface, 'routes/users.js', 18);
  assert.equal(documents.fullPath, '/api/users/documents/:name');

  assert.equal(findRouteForFinding(surface, 'controllers/users.js', 29), null);
});
