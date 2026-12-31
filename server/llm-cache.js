/**
 * LLM response cache keyed by (file content hash + prompt version + prompt hash).
 * Persisted to a JSON file in the data directory so re-scans of unchanged files
 * skip the Ollama call entirely.
 *
 * The cache stores the validated response object, not the raw prompt text, so
 * repository code never persists in a form that could be confused with
 * instructions. Only a content hash (SHA-256) of the file is stored as part of
 * the key — the file contents themselves are never written to the cache file.
 */
import fs from 'node:fs/promises';
import crypto from 'node:crypto';
import path from 'node:path';
import { config } from './config.js';

const PROMPT_VERSION = config.llm.promptVersion;
const CACHE_FILE = path.resolve(config.dataDir, 'llm-cache.json');
const MAX_ENTRIES = Math.max(0, config.llm.cache.maxEntries);
const ENABLED = config.llm.cache.enabled;

let cache = null;
let loaded = false;
let hits = 0;
let misses = 0;

function hashFile(content) {
  return crypto.createHash('sha256').update(content, 'utf8').digest('hex');
}

function hashPrompt(system, prompt) {
  return crypto.createHash('sha256').update(`${system}\n---\n${prompt}`, 'utf8').digest('hex');
}

function cacheKey(fileHash, system, prompt) {
  const promptHash = hashPrompt(system, prompt);
  return crypto
    .createHash('sha256')
    .update(`${PROMPT_VERSION}:${fileHash}:${promptHash}`, 'utf8')
    .digest('hex');
}

async function loadCache() {
  if (loaded) return cache;
  loaded = true;
  cache = new Map();
  if (!ENABLED) return cache;
  try {
    const text = await fs.readFile(CACHE_FILE, 'utf8');
    const parsed = JSON.parse(text);
    if (Array.isArray(parsed)) {
      for (const entry of parsed) {
        if (entry.key && entry.value) cache.set(entry.key, entry.value);
      }
    }
  } catch {
    // Cache file doesn't exist or is corrupt — start empty.
    cache = new Map();
  }
  return cache;
}

async function saveCache() {
  if (!ENABLED || !cache) return;
  try {
    await fs.mkdir(path.dirname(CACHE_FILE), { recursive: true });
    const entries = [...cache.entries()].slice(-MAX_ENTRIES).map(([key, value]) => ({ key, value }));
    await fs.writeFile(CACHE_FILE, JSON.stringify(entries, null, 2), 'utf8');
  } catch (error) {
    // Non-fatal: cache write failure doesn't break scans.
  }
}

/** Get a cached LLM response. Returns null on miss or when cache is disabled. */
export async function getCachedResponse(system, prompt, fileContent) {
  if (!ENABLED) return null;
  await loadCache();
  const fileHash = hashFile(fileContent ?? '');
  const key = cacheKey(fileHash, system, prompt);
  const entry = cache.get(key);
  if (!entry) {
    misses += 1;
    return null;
  }
  hits += 1;
  // Validate the entry shape before returning.
  if (entry && typeof entry === 'object' && entry.status !== undefined) return entry;
  return null;
}

/** Store an LLM response in the cache. */
export async function setCachedResponse(system, prompt, fileContent, response) {
  if (!ENABLED) return;
  await loadCache();
  const fileHash = hashFile(fileContent ?? '');
  const key = cacheKey(fileHash, system, prompt);
  cache.set(key, response);
  if (cache.size > MAX_ENTRIES * 2) {
    // Soft cap: drop oldest half to keep the file small.
    const keysToDrop = [...cache.keys()].slice(0, MAX_ENTRIES);
    for (const key of keysToDrop) cache.delete(key);
  }
  await saveCache();
}

/** Clear the entire cache. Used by tests. */
export async function clearCache() {
  cache = new Map();
  loaded = false;
  if (ENABLED) {
    try {
      await fs.rm(CACHE_FILE, { force: true });
    } catch {
      // Ignore.
    }
  }
}

/** Get cache statistics for reporting. */
export async function getCacheStats() {
  await loadCache();
  return { enabled: ENABLED, entries: cache.size, maxEntries: MAX_ENTRIES, hits, misses };
}

/** Internal: expose the cache map for testing. */
export const _cacheForTest = () => cache;
