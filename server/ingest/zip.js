import fs from 'node:fs/promises';
import path from 'node:path';
import { pipeline } from 'node:stream/promises';
import { createWriteStream } from 'node:fs';
import yauzl from 'yauzl';
import { config } from '../config.js';
import { isWithin } from '../utils.js';
import { makeTempDir, cleanupDir } from './git.js';
import { SKIP_DIRS, shouldAnalyzeFile } from './file-index.js';

const UNIX_TYPE_MASK = 0o170000;
const UNIX_SYMLINK = 0o120000;

function openZip(buffer) {
  return new Promise((resolve, reject) => {
    yauzl.fromBuffer(buffer, { lazyEntries: true, validateEntrySizes: true }, (error, zipfile) => {
      if (error) reject(error);
      else resolve(zipfile);
    });
  });
}

export function sanitizeEntryName(fileName) {
  if (typeof fileName !== 'string' || fileName.length === 0) throw new Error('Empty zip entry');
  if (fileName.includes('\0')) throw new Error('Invalid zip entry');
  let name = fileName.replace(/\\/g, '/');
  if (name.startsWith('/') || /^[A-Za-z]:\//.test(name)) throw new Error('Absolute path in zip');
  name = name.replace(/^\.\//, '');
  const segments = name.split('/').filter((segment) => segment !== '' && segment !== '.');
  if (segments.some((segment) => segment === '..')) throw new Error('Path traversal in zip');
  return segments;
}

/**
 * Safe ZIP extraction:
 *  - rejects zip-slip and absolute/drive paths
 *  - skips symlinks, node_modules, binaries, oversized files
 *  - enforces file count, per-file and total uncompressed size limits
 * No entry is ever executed.
 */
export async function extractZip(buffer, { limits = config.limits } = {}) {
  if (!Buffer.isBuffer(buffer) || buffer.length === 0) throw new Error('Empty upload');
  if (buffer.length > limits.maxZipBytes) throw new Error('ZIP exceeds upload size limit');

  const outDir = await makeTempDir('walnut-zip-');
  const stats = { entries: 0, extracted: 0, skipped: 0, bytes: 0, reasons: {} };
  const skip = (reason) => {
    stats.skipped += 1;
    stats.reasons[reason] = (stats.reasons[reason] ?? 0) + 1;
  };

  try {
    const zipfile = await openZip(buffer);
    await new Promise((resolve, reject) => {
      let settled = false;
      let processing = Promise.resolve();
      const fail = (error) => {
        if (settled) return;
        settled = true;
        zipfile.close();
        reject(error);
      };
      const finish = () => {
        if (settled) return;
        settled = true;
        zipfile.close();
        resolve();
      };

      zipfile.on('error', fail);
      zipfile.on('end', () => processing.then(finish).catch(fail));
      zipfile.on('entry', (entry) => {
        stats.entries += 1;
        processing = processing
          .then(async () => {
            if (stats.entries > limits.maxZipFiles * 3) {
              throw new Error(`ZIP contains too many entries (limit ${limits.maxZipFiles})`);
            }
            const isDirectory = /\/$/.test(entry.fileName);
            const mode = (entry.externalFileAttributes >>> 16) & UNIX_TYPE_MASK;
            if (mode === UNIX_SYMLINK) {
              skip('symlink');
              return;
            }

            let segments;
            try {
              segments = sanitizeEntryName(entry.fileName);
            } catch (error) {
              throw new Error(`Unsafe ZIP entry blocked: ${error.message}`);
            }
            if (segments.length === 0) return;

            const lowerSegments = segments.map((segment) => segment.toLowerCase());
            if (lowerSegments.some((segment) => SKIP_DIRS.has(segment))) {
              skip('excluded-directory');
              return;
            }
            if (isDirectory) return;
            const relative = segments.join('/');
            if (!shouldAnalyzeFile(relative)) {
              skip('type');
              return;
            }

            if (entry.uncompressedSize > limits.maxFileBytes) {
              skip('size');
              return;
            }
            if (stats.bytes + entry.uncompressedSize > limits.maxUncompressedBytes) {
              throw new Error('ZIP exceeds uncompressed size limit');
            }
            if (stats.extracted >= limits.maxZipFiles) {
              throw new Error(`ZIP exceeds file count limit (${limits.maxZipFiles})`);
            }

            const target = path.resolve(outDir, relative);
            if (!isWithin(outDir, target) || target === outDir) {
              throw new Error('ZIP entry escaped extraction directory');
            }
            await fs.mkdir(path.dirname(target), { recursive: true });

            const readStream = await new Promise((res, rej) =>
              zipfile.openReadStream(entry, (error, stream) => (error ? rej(error) : res(stream))),
            );
            await pipeline(readStream, createWriteStream(target, { flags: 'w', mode: 0o600 }));
            stats.extracted += 1;
            stats.bytes += entry.uncompressedSize;
          })
          .then(() => {
            if (!settled) zipfile.readEntry();
          })
          .catch(fail);
      });

      zipfile.readEntry();
    });

    // Collapse a single wrapping folder (the usual GitHub zip layout).
    const topLevel = await fs.readdir(outDir, { withFileTypes: true });
    const visible = topLevel.filter((entry) => entry.name !== '__MACOSX');
    if (visible.length === 1 && visible[0].isDirectory()) {
      return { dir: path.join(outDir, visible[0].name), cleanup: () => cleanupDir(outDir), stats };
    }
    return { dir: outDir, cleanup: () => cleanupDir(outDir), stats };
  } catch (error) {
    await cleanupDir(outDir);
    throw error;
  }
}
