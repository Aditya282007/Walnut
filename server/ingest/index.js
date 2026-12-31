import path from 'node:path';
import { cloneRepository } from './git.js';
import { extractZip } from './zip.js';
import { RepoIndex } from './file-index.js';
import { config } from '../config.js';
import { redactEvidence } from '../utils.js';

export function displaySourceName(source) {
  if (source.type === 'url') return source.url.replace(/^https:\/\/(www\.)?github\.com\//, '');
  return source.name ?? 'uploaded.zip';
}

/**
 * Prepare a repository for read-only analysis. Returns an index plus a cleanup
 * callback. Nothing from the scanned repository is installed or executed.
 */
export async function prepareRepo({ source, buffer, signal, limits = config.limits }) {
  let prepared;
  if (source.type === 'url') {
    prepared = await cloneRepository(source.url, { signal, branch: source.branch });
  } else {
    prepared = await extractZip(buffer, { limits });
  }

  try {
    const index = await RepoIndex.build(prepared.dir, limits);
    if (index.files.length === 0) {
      throw new Error('No analyzable source files found in repository');
    }
    return {
      dir: prepared.dir,
      cleanup: prepared.cleanup,
      index,
      meta: {
        displayName: displaySourceName(source),
        ingestedFiles: index.files.length,
        bytes: index.totalBytes,
        skipped: index.skipped,
        zip: prepared.stats ?? null,
      },
    };
  } catch (error) {
    await prepared.cleanup();
    throw error;
  }
}

/** Only the supplied relative path can be read; content stays out of logs. */
export async function safeSnippet(index, relative, start, end, maxChars = 2200) {
  const text = await index.readLines(relative, start, end);
  if (!text) return '';
  return redactEvidence(text).slice(0, maxChars);
}

export const ingestInternals = { config, path };
