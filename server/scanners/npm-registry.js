import { config } from '../config.js';
import { safeError } from '../utils.js';

const cache = new Map();
const downloadCache = new Map();
const POPULAR = [
  'lodash', 'react', 'react-dom', 'express', 'axios', 'mongoose', 'jsonwebtoken',
  'dotenv', 'cors', 'bcrypt', 'bcryptjs', 'body-parser', 'helmet', 'next', 'vue',
  'typescript', 'moment', 'request', 'chalk', 'commander', 'debug', 'uuid',
  'socket.io', 'ws', 'pg', 'mysql', 'mysql2', 'sequelize', 'prisma', 'zod', 'joi',
  'passport', 'cookie-parser', 'express-session', 'multer', 'nodemailer', 'redis',
  'jest', 'vite', 'webpack', 'eslint', 'prettier', 'tailwindcss', 'styled-components',
];

function levenshtein(a, b) {
  const left = String(a);
  const right = String(b);
  if (left === right) return 0;
  const rows = Array.from({ length: right.length + 1 }, (_, index) => index);
  for (let i = 1; i <= left.length; i += 1) {
    let previous = rows[0];
    rows[0] = i;
    for (let j = 1; j <= right.length; j += 1) {
      const current = rows[j];
      rows[j] = Math.min(
        rows[j] + 1,
        rows[j - 1] + 1,
        previous + (left[i - 1] === right[j - 1] ? 0 : 1),
      );
      previous = current;
    }
  }
  return rows[right.length];
}

async function timedFetch(url, { signal, timeoutMs = 8000 } = {}) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  const abort = () => controller.abort();
  signal?.addEventListener('abort', abort, { once: true });
  try {
    return await fetch(url, {
      signal: controller.signal,
      headers: { accept: 'application/json', 'user-agent': 'walnut-auditor/0.1' },
    });
  } finally {
    clearTimeout(timer);
    signal?.removeEventListener('abort', abort);
  }
}

export async function getPackage(name, { signal, useCache = true } = {}) {
  if (useCache && cache.has(name)) return cache.get(name);
  try {
    const response = await timedFetch(`${config.scanners.npmRegistry}/${name.replace('/', '%2f')}`, { signal });
    if (response.status === 404) {
      const value = { status: 'not_found', checkedAt: Date.now() };
      cache.set(name, value);
      return value;
    }
    if (!response.ok) return { status: 'error', code: response.status, error: `HTTP ${response.status}` };
    const meta = await response.json();
    const value = { status: 'ok', meta, checkedAt: Date.now() };
    cache.set(name, value);
    return value;
  } catch (error) {
    return { status: 'error', error: safeError(error) };
  }
}

async function getDownloads(name, { signal }) {
  if (downloadCache.has(name)) return downloadCache.get(name);
  try {
    const response = await timedFetch(`https://api.npmjs.org/downloads/point/last-week/${name}`, { signal });
    if (!response.ok) return null;
    const body = await response.json();
    const downloads = Number(body.downloads);
    const value = Number.isFinite(downloads) ? downloads : null;
    downloadCache.set(name, value);
    return value;
  } catch {
    return null;
  }
}

export function similarPopular(name) {
  if (POPULAR.includes(name) || String(name).startsWith('@')) return null;
  for (const popular of POPULAR) {
    const distance = levenshtein(name, popular);
    if (distance === 1 && name.length >= 4) return { popular, distance };
    if (distance === 2 && name.length >= 5 && Math.abs(name.length - popular.length) <= 2) {
      return { popular, distance };
    }
  }
  return null;
}

export async function lookupPackage(name, { signal, runtime = true } = {}) {
  const result = await getPackage(name, { signal });
  if (result.status !== 'ok') return { ...result, downloads: null };
  const latest = result.meta['dist-tags']?.latest;
  const manifest = latest ? result.meta.versions?.[latest] : null;
  const created = result.meta.time?.created ? Date.parse(result.meta.time.created) : null;
  const ageDays = created ? Math.floor((Date.now() - created) / 86_400_000) : null;
  const suspiciousName = similarPopular(name);
  const needsDownloads = suspiciousName || (ageDays !== null && ageDays < 120);
  const downloads = needsDownloads ? await getDownloads(name, { signal }) : null;
  return {
    status: 'ok',
    latest,
    created,
    ageDays,
    downloads,
    scripts: manifest?.scripts ?? {},
    deprecated: Boolean(manifest?.deprecated),
    suspiciousName,
    runtime,
  };
}

export const registryInternals = { levenshtein, POPULAR, cache };
