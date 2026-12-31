import path from 'node:path';
import { fileURLToPath } from 'node:url';
import dotenv from 'dotenv';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
export const ROOT_DIR = path.resolve(__dirname, '..');

// Load .env from the project root (never from the scanned repo).
dotenv.config({ path: path.join(ROOT_DIR, '.env') });

const int = (name, fallback) => {
  const value = Number.parseInt(process.env[name] ?? '', 10);
  return Number.isFinite(value) ? value : fallback;
};

export const config = {
  env: process.env.NODE_ENV ?? 'development',
  host: process.env.HOST ?? '127.0.0.1',
  port: int('PORT', 4317),
  rootDir: ROOT_DIR,
  dataDir: path.resolve(ROOT_DIR, process.env.DATA_DIR ?? 'data'),
  corsOrigins: (process.env.CORS_ORIGIN ?? 'http://127.0.0.1:5173,http://localhost:5173')
    .split(',')
    .map((origin) => origin.trim())
    .filter(Boolean),

  llm: {
    baseUrl: (process.env.OLLAMA_BASE_URL ?? 'http://127.0.0.1:11434').replace(/\/+$/, ''),
    model: process.env.OLLAMA_MODEL ?? 'qwen2.5:7b-instruct-q4_K_M',
    // Tiered models: small model for triage/classification, larger for verifier
    // and auth/injection reasoning. Falls back to the default model when unset.
    triageModel: process.env.OLLAMA_TRIAGE_MODEL ?? null,
    reasonModel: process.env.OLLAMA_REASON_MODEL ?? null,
    timeoutMs: int('LLM_TIMEOUT_MS', 120_000),
    maxInputChars: int('LLM_MAX_INPUT_CHARS', 18_000),
    numCtx: int('LLM_NUM_CTX', 16_384),
    concurrency: Math.max(1, int('LLM_CONCURRENCY', 1)),
    keepAlive: process.env.OLLAMA_KEEP_ALIVE ?? '5m',
    // Prompt version: increment when prompt templates change to bust cache.
    promptVersion: int('LLM_PROMPT_VERSION', 1),
    cache: {
      enabled: process.env.LLM_CACHE_ENABLED !== '0',
      maxEntries: int('LLM_CACHE_MAX_ENTRIES', 1000),
    },
  },

  limits: {
    maxZipBytes: int('MAX_ZIP_BYTES', 50 * 1024 * 1024),
    maxUncompressedBytes: int('MAX_UNCOMPRESSED_BYTES', 200 * 1024 * 1024),
    maxZipFiles: int('MAX_ZIP_FILES', 5000),
    maxRepoFiles: int('MAX_REPO_FILES', 4000),
    maxFileBytes: int('MAX_FILE_BYTES', 512 * 1024),
    maxScanBytes: int('MAX_SCAN_BYTES', 1024 * 1024 * 1024),
    maxCandidates: int('MAX_CANDIDATES', 150),
    verifyMaxLlm: int('VERIFY_MAX_LLM', 24),
  },

  scanners: {
    semgrepConfig: process.env.SEMGREP_CONFIG || null,
    timeoutMs: int('SCANNER_TIMEOUT_MS', 180_000),
    npmRegistry: (process.env.NPM_REGISTRY ?? 'https://registry.npmjs.org').replace(/\/+$/, ''),
    // Opt-in: gitleaks git-history scan uses a separate full-history clone.
    // Disabled by default because full clones are larger and slower than the
    // standard shallow clone used by the rest of the pipeline.
    gitHistory: process.env.GITLEAKS_GIT_HISTORY === '1',
  },

  enableFixer: process.env.ENABLE_FIXER === '1',
  sampleRepoUrl: process.env.SAMPLE_REPO_URL ?? 'https://github.com/OWASP/NodeGoat',
  version: '0.1.0',
};

// Directory for storing fix buffers and patch bundles (under data dir).
export const FIX_DIR = path.resolve(ROOT_DIR, process.env.FIX_DIR ?? path.join('data', 'fix-buffers'));

export const isLoopback = (host) =>
  ['127.0.0.1', 'localhost', '::1'].includes((host ?? '').toLowerCase());
