import assert from 'node:assert/strict';
import test from 'node:test';
import { run as runInjection } from '../agents/injection.js';

test('injection agent does not match its own dangerouslySetInnerHTML regex', async () => {
  const source = [
    'const matcher = /dangerouslySetInnerHTML/;',
    'const view = <div dangerouslySetInnerHTML={{ __html: html }} />;',
  ].join('\n');
  const file = { path: 'src/View.jsx', ext: '.jsx' };
  const context = {
    index: {
      files: [file],
      sourceFiles: () => [file],
      read: async () => source,
    },
    stack: {},
    attackSurface: { routes: [], routeFiles: [] },
    scannerFindings: [],
    signal: new AbortController().signal,
    hasLlm: false,
    llmEnabled: false,
    progress: () => {},
    scanPatch: () => {},
    saveRaw: async () => {},
    scanId: 'test',
  };

  const findings = await runInjection(context);
  const xss = findings.filter((finding) => finding.cwe === 'CWE-79');
  assert.equal(xss.length, 1);
  assert.equal(xss[0].lineStart, 2);
  assert.equal(xss[0].lineEnd, 2);
});
