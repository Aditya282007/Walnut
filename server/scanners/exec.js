import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { safeError, stripAnsi } from '../utils.js';

const execFileAsync = promisify(execFile);
const probeCache = new Map();

export async function runTool(bin, args, { timeoutMs = 120_000, signal, cwd } = {}) {
  const started = Date.now();
  try {
    const { stdout, stderr } = await execFileAsync(bin, args, {
      timeout: timeoutMs,
      maxBuffer: 30 * 1024 * 1024,
      windowsHide: true,
      signal,
      cwd,
      env: { ...process.env, NO_COLOR: '1', FORCE_COLOR: '0' },
    });
    return {
      ok: true,
      stdout: stripAnsi(stdout),
      stderr: stripAnsi(stderr),
      code: 0,
      durationMs: Date.now() - started,
    };
  } catch (error) {
    return {
      ok: false,
      stdout: stripAnsi(error.stdout ?? ''),
      stderr: stripAnsi(error.stderr ?? ''),
      code: typeof error.code === 'number' ? error.code : null,
      unavailable: error.code === 'ENOENT',
      timedOut: error.killed === true,
      error: safeError(error),
      durationMs: Date.now() - started,
    };
  }
}

export async function probeTool(bin, { force = false } = {}) {
  const cached = probeCache.get(bin);
  if (!force && cached && Date.now() - cached.checkedAt < 60_000) return cached;
  const result = await runTool(bin, ['--version'], { timeoutMs: 15_000 });
  const version = (result.stdout || result.stderr).split(/\r?\n/).find((line) => line.trim())?.trim().slice(0, 160) ?? '';
  const status = {
    checkedAt: Date.now(),
    available: !result.unavailable,
    version: result.unavailable ? null : version,
    error: result.unavailable ? 'not installed' : result.ok ? null : result.error,
  };
  probeCache.set(bin, status);
  return status;
}

export function resetProbes() {
  probeCache.clear();
}
