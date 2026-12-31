import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { config } from '../config.js';
import { normalizeGitHubUrl } from '../schema.js';
import { safeError } from '../utils.js';

const execFileAsync = promisify(execFile);

export async function makeTempDir(prefix = 'walnut-') {
  return fs.mkdtemp(path.join(os.tmpdir(), prefix));
}

export async function cleanupDir(dir) {
  if (!dir) return;
  // Never delete anything outside the OS temp directory.
  const tempRoot = path.resolve(os.tmpdir());
  const target = path.resolve(dir);
  if (!target.startsWith(tempRoot + path.sep)) return;
  try {
    await fs.rm(target, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
  } catch (error) {
    console.warn(`[ingest] cleanup failed: ${safeError(error)}`);
  }
}

/** Measure the total size of a directory in bytes. */
async function dirSize(dir) {
  let total = 0;
  const entries = await fs.readdir(dir, { withFileTypes: true });
  for (const entry of entries) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      total += await dirSize(full);
    } else if (entry.isFile()) {
      const stat = await fs.stat(full).catch(() => null);
      if (stat) total += stat.size;
    }
  }
  return total;
}

/**
 * Clone a public GitHub repo using an argument array (never a shell string)
 * into an isolated temp directory. Only https://github.com/owner/repo passes
 * validation. The caller must clean up the returned directory.
 *
 * Security:
 *  - URL validated via normalizeGitHubUrl (only github.com, https only)
 *  - execFile with args array; "--" separator before URL prevents option injection
 *  - GIT_TERMINAL_PROMPT=0, GIT_ASKPASS=echo, GIT_CONFIG_NOSYSTEM=1
 *  - Submodules disabled, git hooks disabled
 *  - Repo size limit enforced after clone
 *  - Isolated temp dir, always cleaned up
 */
export async function cloneRepository(url, { signal, branch, depth = '1' } = {}) {
  const { url: safeUrl, branch: normalizedBranch } = normalizeGitHubUrl(url);
  const effectiveBranch = branch ?? normalizedBranch;
  const dir = await makeTempDir('walnut-clone-');

  const args = [
    'clone',
  ];

  if (depth !== undefined && depth !== null) {
    args.push('--depth', String(depth));
  }

  args.push(
    '--single-branch',
    '--no-tags',
    '--no-recurse-submodules',
    '--quiet',
  );

  if (effectiveBranch) {
    args.push('--branch', effectiveBranch);
  }

  // "--" separates options from the URL so the URL can never be parsed as a git option.
  args.push('--', safeUrl, dir);

  try {
    await execFileAsync('git', args, {
      timeout: config.scanners.timeoutMs,
      maxBuffer: 4 * 1024 * 1024,
      windowsHide: true,
      signal,
      env: {
        ...process.env,
        GIT_TERMINAL_PROMPT: '0',
        GIT_ASKPASS: 'echo',
        GIT_CONFIG_NOSYSTEM: '1',
        // Disable git hooks by pointing core.hooksPath to the null device.
        GIT_CONFIG_COUNT: '1',
        GIT_CONFIG_KEY_0: 'core.hooksPath',
        GIT_CONFIG_VALUE_0: process.platform === 'win32' ? 'nul' : '/dev/null',
      },
    });

    // Enforce repo size limit after clone.
    const size = await dirSize(dir).catch(() => 0);
    if (size > config.limits.maxScanBytes) {
      await cleanupDir(dir);
      throw new Error(
        `Repository too large: ${Math.round(size / 1024 / 1024)} MB exceeds the ${Math.round(config.limits.maxScanBytes / 1024 / 1024)} MB limit.`,
      );
    }

    const stat = await fs.stat(path.join(dir, '.git')).catch(() => null);
    if (!stat) throw new Error('Clone did not produce a git repository');
    return { dir, cleanup: () => cleanupDir(dir), url: safeUrl, branch: effectiveBranch };
  } catch (error) {
    await cleanupDir(dir);
    if (error.name === 'AbortError') throw new Error('Clone cancelled');

    const stderr = String(error.stderr ?? '').split(/\r?\n/).slice(0, 5).join(' ').trim();
    const message = stderr || safeError(error);

    if (error.killed === true || error.code === 'ETIMEDOUT' || /timeout/i.test(message)) {
      throw new Error(`Clone timed out after ${Math.round(config.scanners.timeoutMs / 1000)} seconds.`);
    }
    if (/ENOENT/.test(message) && !error.stderr) {
      throw new Error('git is not installed. Install git to scan repository URLs.');
    }
    if (/repository not found/i.test(message) || /not found/i.test(message)) {
      throw new Error('Repository not found. Make sure the URL is correct and the repository is public.');
    }
    if (/authentication failed/i.test(message) || /could not read username/i.test(message) || /access denied/i.test(message)) {
      throw new Error('Authentication failed. This repository may be private or requires access credentials.');
    }
    if (/too large/i.test(message)) {
      throw new Error(message);
    }

    throw new Error(`git clone failed: ${message}`);
  }
}

export const cloneLimits = config.limits;
