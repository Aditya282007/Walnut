import fs from 'node:fs/promises';
import path from 'node:path';
import { config } from '../config.js';
import { isWithin, relativePosix, truncate } from '../utils.js';

export const SKIP_DIRS = new Set([
  '.git',
  '.hg',
  '.svn',
  'node_modules',
  'bower_components',
  'vendor',
  'dist',
  'build',
  'out',
  '.next',
  '.nuxt',
  '.output',
  'coverage',
  '.nyc_output',
  '__pycache__',
  '.venv',
  'venv',
  '.cache',
  '.turbo',
  '.parcel-cache',
  '.idea',
  '.vscode',
  'tmp',
  'temp',
]);

const BINARY_EXT = new Set([
  '.png', '.jpg', '.jpeg', '.gif', '.webp', '.ico', '.svg', '.bmp', '.tiff',
  '.woff', '.woff2', '.ttf', '.eot', '.otf',
  '.zip', '.gz', '.tgz', '.bz2', '.7z', '.rar', '.jar', '.war',
  '.exe', '.dll', '.so', '.dylib', '.bin', '.class', '.o', '.a', '.node',
  '.pdf', '.doc', '.docx', '.xls', '.xlsx', '.ppt', '.pptx',
  '.mp3', '.mp4', '.mov', '.avi', '.mkv', '.wav', '.flac',
  '.sqlite', '.db', '.mdb', '.pdb', '.map', '.wasm',
]);

const TEXT_EXT = new Set([
  '.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs', '.json', '.json5',
  '.yml', '.yaml', '.toml', '.ini', '.conf', '.config', '.properties',
  '.prisma', '.sql', '.graphql', '.gql', '.html', '.htm',
  '.vue', '.svelte', '.astro', '.sh', '.bash', '.zsh', '.ps1',
  '.dockerfile', '.env', '.example', '.sample', '.txt', '.md', '.xml',
]);

const SPECIAL_FILES = new Set([
  'dockerfile', 'docker-compose.yml', 'docker-compose.yaml', 'procfile',
  '.env', '.env.local', '.env.development', '.env.production', '.env.test',
  '.npmrc', '.yarnrc', '.nvmrc', 'makefile', 'package.json', 'package-lock.json',
  'yarn.lock', 'pnpm-lock.yaml', 'requirements.txt', 'gemfile',
]);

export const isSourceFile = (relative) => /\.(?:js|jsx|ts|tsx|mjs|cjs)$/i.test(relative);

export function guessLanguage(relative) {
  const ext = path.extname(relative).toLowerCase();
  if (ext === '.js' || ext === '.mjs' || ext === '.cjs') return 'javascript';
  if (ext === '.jsx') return 'jsx';
  if (ext === '.ts') return 'typescript';
  if (ext === '.tsx') return 'tsx';
  if (ext === '.json') return 'json';
  if (ext === '.prisma') return 'prisma';
  if (ext === '.sql') return 'sql';
  if (ext === '.yml' || ext === '.yaml') return 'yaml';
  if (relative.toLowerCase().includes('.env')) return 'env';
  return 'text';
}

export function shouldAnalyzeFile(relative) {
  const base = path.basename(relative).toLowerCase();
  if (SPECIAL_FILES.has(base)) return true;
  if (base.startsWith('.env.')) return !base.endsWith('.example') && !base.endsWith('.sample');
  if (base.endsWith('.min.js') || base.endsWith('.min.css')) return false;
  if (base.endsWith('.lock') || base.endsWith('-lock.json') || base === 'yarn.lock' || base === 'pnpm-lock.yaml') {
    return true; // dependency parsing only
  }
  const ext = path.extname(base);
  if (BINARY_EXT.has(ext)) return false;
  return TEXT_EXT.has(ext) || ext === '';
}

async function looksBinary(file) {
  const handle = await fs.open(file, 'r');
  try {
    const buffer = Buffer.alloc(1024);
    const { bytesRead } = await handle.read(buffer, 0, 1024, 0);
    return buffer.subarray(0, bytesRead).includes(0);
  } finally {
    await handle.close();
  }
}

/** Read-only, bounded view of a repository. Enforces path containment on reads. */
export class RepoIndex {
  constructor(root, limits = config.limits) {
    this.root = root;
    this.realRoot = root;
    this.limits = limits;
    this.files = [];
    this.fileMap = new Map();
    this.skipped = { files: 0, bytes: 0, reasons: {} };
    this.truncated = false;
    this.totalBytes = 0;
  }

  static async build(root, limits = config.limits) {
    const index = new RepoIndex(root, limits);
    index.realRoot = await fs.realpath(root);
    let count = 0;
    let bytes = 0;

    const queue = [root];
    while (queue.length > 0) {
      const dir = queue.shift();
      let entries;
      try {
        entries = await fs.readdir(dir, { withFileTypes: true });
      } catch {
        continue;
      }
      entries.sort((a, b) => a.name.localeCompare(b.name));
      for (const entry of entries) {
        const absolute = path.join(dir, entry.name);
        const relative = relativePosix(root, absolute);
        if (entry.isSymbolicLink()) {
          index.skipped.files += 1;
          index.skipped.reasons.symlink = (index.skipped.reasons.symlink ?? 0) + 1;
          continue;
        }
        if (entry.isDirectory()) {
          if (SKIP_DIRS.has(entry.name.toLowerCase())) {
            index.skipped.reasons.directory = (index.skipped.reasons.directory ?? 0) + 1;
            continue;
          }
          queue.push(absolute);
          continue;
        }
        if (!entry.isFile()) continue;
        if (!shouldAnalyzeFile(relative)) {
          index.skipped.files += 1;
          index.skipped.reasons.type = (index.skipped.reasons.type ?? 0) + 1;
          continue;
        }
        let stat;
        try {
          stat = await fs.stat(absolute);
        } catch {
          continue;
        }
        if (stat.size > limits.maxFileBytes) {
          index.skipped.files += 1;
          index.skipped.bytes += stat.size;
          index.skipped.reasons.size = (index.skipped.reasons.size ?? 0) + 1;
          continue;
        }
        if (stat.size > 0) {
          let binary = false;
          try {
            binary = await looksBinary(absolute);
          } catch {
            binary = true;
          }
          if (binary) {
            index.skipped.files += 1;
            index.skipped.reasons.binary = (index.skipped.reasons.binary ?? 0) + 1;
            continue;
          }
        }
        if (count >= limits.maxRepoFiles || bytes + stat.size > limits.maxScanBytes) {
          index.truncated = true;
          break;
        }
        const info = { path: relative, size: stat.size, lang: guessLanguage(relative), ext: path.extname(relative).toLowerCase() };
        index.files.push(info);
        index.fileMap.set(relative, info);
        count += 1;
        bytes += stat.size;
      }
      if (index.truncated) break;
    }

    index.totalBytes = bytes;
    index.sortFiles();
    if (index.truncated) {
      index.skipped.reasons.limit = (index.skipped.reasons.limit ?? 0) + 1;
    }
    return index;
  }

  sortFiles() {
    const priority = (file) => {
      const base = path.basename(file.path).toLowerCase();
      if (base === 'package.json') return 0;
      if (/(^|\/)(?:app|server|index|main)\.(?:js|ts|mjs|cjs)$/.test(file.path)) return 1;
      if (/(^|\/)(?:routes?|controllers?|middleware|middlewares|auth|api)(\/|\.)/i.test(file.path)) return 2;
      if (file.lang === 'javascript' || file.lang === 'typescript' || file.lang === 'jsx' || file.lang === 'tsx') return 3;
      if (file.lang === 'env' || /\.(?:json|ya?ml|prisma|sql)$/i.test(file.path)) return 4;
      return 5;
    };
    this.files.sort((a, b) => priority(a) - priority(b) || a.path.localeCompare(b.path));
  }

  has(relative) {
    return this.fileMap.has(relative);
  }

  get(relative) {
    return this.fileMap.get(relative) ?? null;
  }

  list({ extensions = null, include = null, exclude = null, limit = Infinity } = {}) {
    const includeRe = include ? new RegExp(include, 'i') : null;
    const excludeRe = exclude ? new RegExp(exclude, 'i') : null;
    return this.files
      .filter((file) => {
        if (extensions && !extensions.includes(file.ext)) return false;
        if (includeRe && !includeRe.test(file.path)) return false;
        if (excludeRe && excludeRe.test(file.path)) return false;
        return true;
      })
      .slice(0, limit);
  }

  sourceFiles(limit = Infinity) {
    return this.files.filter((file) => isSourceFile(file.path)).slice(0, limit);
  }

  async read(relative, { maxBytes = 1_000_000 } = {}) {
    const clean = String(relative ?? '').replace(/\\/g, '/').replace(/^\.?\//, '');
    if (!clean || clean.includes('\0')) return null;
    const absolute = path.resolve(this.root, clean);
    if (!isWithin(this.root, absolute)) return null;
    let real;
    try {
      real = await fs.realpath(absolute);
    } catch {
      return null;
    }
    if (!isWithin(this.realRoot, real)) return null;
    const info = this.fileMap.get(clean);
    if (info && info.size > maxBytes) {
      return truncate(await fs.readFile(real, 'utf8'), maxBytes);
    }
    try {
      const stat = await fs.stat(real);
      if (!stat.isFile() || stat.size > maxBytes) return null;
      return await fs.readFile(real, 'utf8');
    } catch {
      return null;
    }
  }

  async readLines(relative, start, end) {
    const content = await this.read(relative, { maxBytes: 2_000_000 });
    if (content === null) return null;
    const lines = content.split(/\r?\n/);
    const from = Math.max(1, start ?? 1);
    const to = Math.min(lines.length, end ?? from);
    return lines.slice(from - 1, to).join('\n');
  }

  async readJson(relative) {
    const content = await this.read(relative);
    if (!content) return null;
    try {
      return JSON.parse(content);
    } catch {
      return null;
    }
  }

  summary() {
    return {
      files: this.files.length,
      bytes: this.totalBytes,
      skipped: this.skipped,
      truncated: this.truncated,
      sourceFiles: this.files.filter((file) => isSourceFile(file.path)).length,
    };
  }
}
