import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import path from 'node:path';
import test from 'node:test';
import { extractZip, sanitizeEntryName } from '../ingest/zip.js';
import { createZip } from './helpers/zip-builder.js';

test('sanitizeEntryName normalises safe paths', () => {
  assert.deepEqual(sanitizeEntryName('repo/src/app.js'), ['repo', 'src', 'app.js']);
  assert.deepEqual(sanitizeEntryName('./repo//src/app.js'), ['repo', 'src', 'app.js']);
  assert.deepEqual(sanitizeEntryName('repo\\src\\app.js'), ['repo', 'src', 'app.js']);
  assert.deepEqual(sanitizeEntryName('file.txt'), ['file.txt']);
});

test('sanitizeEntryName rejects traversal, absolute and malformed paths', () => {
  assert.throws(() => sanitizeEntryName('../evil.txt'), /Path traversal/);
  assert.throws(() => sanitizeEntryName('repo/../../evil.txt'), /Path traversal/);
  assert.throws(() => sanitizeEntryName('/etc/passwd'), /Absolute path/);
  assert.throws(() => sanitizeEntryName('C:/Windows/system32'), /Absolute path/);
  assert.throws(() => sanitizeEntryName('a\0b'), /Invalid zip entry/);
  assert.throws(() => sanitizeEntryName(''), /Empty zip entry/);
  assert.throws(() => sanitizeEntryName(null), /Empty zip entry/);
});

test('extractZip extracts safe files, skips symlinks and excluded paths', async () => {
  const buffer = createZip([
    { name: 'wrapper/', directory: true },
    { name: 'wrapper/package.json', data: '{"name":"fixture"}' },
    { name: 'wrapper/.env', data: 'DB_PASSWORD=secret-value\n' },
    { name: 'wrapper/src/', directory: true },
    { name: 'wrapper/src/app.js', data: "const express = require('express');\n" },
    { name: 'wrapper/node_modules/pkg/index.js', data: 'module.exports = 1;\n' },
    { name: 'wrapper/logo.png', data: Buffer.from([0x89, 0x50, 0x4e, 0x47]) },
    { name: 'wrapper/escape', symlink: '../../etc/passwd' },
  ]);

  const result = await extractZip(buffer);
  try {
    assert.match(result.dir, /wrapper$/);
    assert.equal(result.stats.extracted, 3);
    assert.equal(result.stats.skipped, 3);
    assert.equal(await fs.readFile(path.join(result.dir, 'package.json'), 'utf8'), '{"name":"fixture"}');
    assert.match(await fs.readFile(path.join(result.dir, '.env'), 'utf8'), /secret-value/);
    await fs.access(path.join(result.dir, 'src', 'app.js'));
    await assert.rejects(fs.access(path.join(result.dir, 'node_modules')));
    await assert.rejects(fs.access(path.join(result.dir, 'logo.png')));
    await assert.rejects(fs.access(path.join(result.dir, 'escape')));
  } finally {
    await result.cleanup();
  }
});

test('extractZip blocks zip-slip entries', async () => {
  const buffer = createZip([
    { name: 'ok.txt', data: 'ok' },
    { name: '../evil.txt', data: 'owned' },
  ]);
  await assert.rejects(extractZip(buffer), /Unsafe ZIP entry blocked|invalid relative path/);
});

test('extractZip enforces per-file and total entry limits', async () => {
  const buffer = createZip([
    { name: 'a.js', data: 'a' },
    { name: 'b.js', data: 'b' },
    { name: 'c.js', data: 'c' },
  ]);
  await assert.rejects(
    extractZip(buffer, {
      limits: {
        maxZipBytes: 1024 * 1024,
        maxUncompressedBytes: 1024 * 1024,
        maxZipFiles: 2,
        maxFileBytes: 1024,
      },
    }),
    /file count limit/,
  );
});

test('extractZip rejects oversized uploads before touching disk', async () => {
  const buffer = createZip([{ name: 'a.js', data: 'a' }]);
  await assert.rejects(
    extractZip(buffer, {
      limits: {
        maxZipBytes: 8,
        maxUncompressedBytes: 1024,
        maxZipFiles: 10,
        maxFileBytes: 1024,
      },
    }),
    /upload size limit/,
  );
});

test('extractZip rejects empty uploads', async () => {
  await assert.rejects(extractZip(Buffer.alloc(0)), /Empty upload/);
  await assert.rejects(extractZip('not a buffer'), /Empty upload/);
});
