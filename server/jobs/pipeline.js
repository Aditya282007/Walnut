import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';

import { config } from '../config.js';
import { llmStatus } from '../llm.js';
import { storage } from '../storage.js';
import { prepareRepo } from '../ingest/index.js';
import { runScanners } from '../scanners/index.js';
import * as recon from '../agents/recon.js';
import * as orchestrator from '../agents/orchestrator.js';
import * as verifier from '../agents/verifier.js';
import * as reporter from '../agents/reporter.js';
import * as fixer from '../agents/fixer.js';
import { publish, registerAbort, clearAbort } from '../events.js';
import { safeError } from '../utils.js';
import { getCacheStats } from '../llm-cache.js';
import { applyFixesToTemp } from '../agents/fixer.js';

const PHASES = ['ingest', 'recon', 'detect', 'agents', 'verify', 'report'];

/**
 * Background audit pipeline:
 * ingest -> recon -> detect -> agents -> verify -> report
 * Repository code is only ever read, never installed or executed.
 */

/**
 * Apply validated fix diffs in place to the scanned repo so subsequent
 * pipeline stages (recon, detect, agents, verify) analyze the fixed code.
 * Uses `git apply`; diffs that fail to apply are skipped. The original
 * upload is never modified (this runs on the isolated temp clone/extract).
 */
async function applyFixes(repoDir, fixes) {
  if (!fixes || fixes.length === 0) return 0;
  const execFileAsync = promisify(execFile);
  let applied = 0;

  const hasGit = (await fs.stat(path.join(repoDir, '.git')).catch(() => null))?.isDirectory();
  if (!hasGit) {
    await execFileAsync('git', ['init'], { cwd: repoDir });
    await execFileAsync('git', ['config', 'user.email', 'walnut@local'], { cwd: repoDir });
    await execFileAsync('git', ['config', 'user.name', 'Walnut'], { cwd: repoDir });
    await execFileAsync('git', ['add', '-A'], { cwd: repoDir });
    await execFileAsync('git', ['commit', '-q', '-m', 'pre-fix'], { cwd: repoDir });
  }

  for (const { filePath, diff } of fixes) {
    const diffFile = path.join(os.tmpdir(), `walnut-fix-${crypto.randomBytes(4).toString('hex')}.diff`);
    await fs.writeFile(diffFile, diff, 'utf8');
    try {
      await execFileAsync('git', ['apply', '--', diffFile], { cwd: repoDir });
      applied += 1;
    } catch {
      // Skip diffs that no longer apply.
    } finally {
      await fs.rm(diffFile, { force: true }).catch(() => {});
    }
  }
  return applied;
}

export async function runPipeline(scanId, { source, buffer, fixDiffs = [] }) {
  const initial = await storage.getScan(scanId);
  if (!initial) throw new Error('Scan not found');

  const controller = registerAbort(scanId);
  const startedAt = new Date().toISOString();
  let currentPhase = 'ingest';
  let stages = { ...initial.stages };
  let patch = {};
  let repository = null;
  let progressWrites = [];
  // Per-stage timing and cache metrics.
  let stageTimings = {};
  let stageStart = {};

  const progress = (event) => {
    const entry = {
      phase: currentPhase,
      agent: event.agent ?? null,
      status: event.status ?? 'progress',
      message: String(event.message ?? '').slice(0, 600),
      detail: event.detail ?? null,
      counts: event.counts ?? null,
    };
    const write = storage
      .appendProgress(scanId, entry)
      .then((saved) => {
        if (saved) publish(scanId, 'progress', { seq: saved.seq, ts: saved.ts, ...entry });
      })
      .catch((error) => console.warn(`[pipeline] progress write failed: ${safeError(error)}`));
    progressWrites.push(write);
    return write;
  };

  const flushProgress = async () => {
    if (progressWrites.length > 0) await Promise.allSettled(progressWrites);
    progressWrites = [];
  };

  const applyPatch = async () => {
    if (Object.keys(patch).length === 0) return null;
    const current = await storage.getScan(scanId);
    if (!current) return null;
    const next = { ...current, ...patch, stages, updatedAt: new Date().toISOString() };
    if (patch.stats) next.stats = { ...current.stats, ...patch.stats };
    patch = {};
    const saved = await storage.updateScan(scanId, next);
    if (saved) context.scan = saved;
    return saved;
  };

  const setStage = async (phase, status) => {
    stages = { ...stages, [phase]: status };
    // Record timing when a stage transitions out of 'running'.
    if (status !== 'running' && stageStart[phase]) {
      stageTimings[phase] = Date.now() - stageStart[phase];
      stageStart[phase] = null;
    }
    await storage.updateScan(scanId, { stages, updatedAt: new Date().toISOString() });
  };

  const context = {
    scanId,
    source,
    index: null,
    stack: null,
    attackSurface: null,
    scannerFindings: [],
    dependencies: [],
    candidates: [],
    allFindings: [],
    confirmed: [],
    rejected: [],
    scan: initial,
    hasLlm: false,
    llmEnabled: false,
    signal: controller.signal,
    progress,
    scanPatch: (values) => {
      if (values?.stats) {
        patch.stats = { ...(patch.stats ?? {}), ...values.stats };
        const { stats, ...rest } = values;
        patch = { ...patch, ...rest };
      } else {
        patch = { ...patch, ...values };
      }
    },
    saveRaw: (name, data) => storage.saveRaw(scanId, name, data),
  };

  try {
    const llm = await llmStatus({ force: true });
    context.hasLlm = Boolean(llm.ok && llm.modelPresent);
    context.llmEnabled = context.hasLlm;
    patch.llm = {
      available: context.hasLlm,
      model: config.llm.model,
      baseUrl: config.llm.baseUrl,
      reason: llm.error ?? null,
    };
    await storage.updateScan(scanId, {
      status: 'running',
      startedAt,
      llm: patch.llm,
      error: null,
      stages,
    });
    if (!context.hasLlm) {
      progress({
        agent: 'Pipeline',
        status: 'warning',
        message: `LLM unavailable (${llm.error ?? 'model not ready'}); continuing with deterministic scanners and parsers`,
      });
    }

    // ---------------- ingest ----------------
    await setStage('ingest', 'running');
    stageStart.ingest = Date.now();
    progress({ agent: 'Ingest', status: 'started', message: source.type === 'url' ? 'Cloning repository into an isolated temp directory…' : 'Validating and extracting ZIP archive…' });
    repository = await prepareRepo({ source, buffer, signal: controller.signal, limits: config.limits });
    buffer = null;
    context.index = repository.index;
    context.repositoryDir = repository.dir;
    context.meta = repository.meta;
    patch.stats = {
      files: repository.index.files.length,
      bytes: repository.index.totalBytes,
    };
    patch.source = {
      ...source,
      displayName: repository.meta.displayName,
      skipStats: repository.meta.skipped,
      zipStats: repository.meta.zip,
    };
    patch.repository = {
      files: repository.index.files.length,
      bytes: repository.index.totalBytes,
      skipped: repository.index.skipped,
      truncated: repository.index.truncated,
    };
    progress({
      agent: 'Ingest',
      status: 'done',
      message: `${repository.index.files.length} analyzable files (${Math.round(repository.index.totalBytes / 1024)} KB)${repository.index.skipped.files ? `, ${repository.index.skipped.files} skipped` : ''}`,
      counts: repository.index.files.length,
    });
    await setStage('ingest', 'done');
    await flushProgress();
    await applyPatch();

    // Apply validated fix diffs to the isolated repo copy before detection,
    // so the fix-and-rescan analyzes the patched code. The original upload
    // is never modified.
    if (fixDiffs.length > 0) {
      const applied = await applyFixes(repository.dir, fixDiffs);
      context.progress({
        agent: 'Fixer',
        status: 'progress',
        message: `Applied ${applied}/${fixDiffs.length} fix patch(es) to isolated copy`,
      });
    }

    // ---------------- recon ----------------
    currentPhase = 'recon';
    await setStage('recon', 'running');
    stageStart.recon = Date.now();
    await recon.run(context);
    await flushProgress();
    await applyPatch();
    await setStage('recon', 'done');

    // ---------------- detect ----------------
    currentPhase = 'detect';
    await setStage('detect', 'running');
    stageStart.detect = Date.now();
    progress({ agent: 'Scanners', status: 'started', message: 'Running available security scanners…' });
    const detection = await runScanners(repository.dir, {
      index: repository.index,
      signal: controller.signal,
      source: context.source,
      onProgress: (event) => progress({ agent: event.name === 'osv' ? 'osv-scanner' : event.name, status: event.status, message: event.message, counts: event.counts }),
    });
    context.scannerFindings = detection.findings;
    patch.scanners = detection.scanners;
    patch.stats = { rawFindings: detection.findings.length };
    await context.saveRaw('scanner-findings.json', detection.findings);
    progress({
      agent: 'Scanners',
      status: 'done',
      message: `${detection.findings.length} raw signal(s); unavailable tools were skipped and will be marked in the report`,
      counts: detection.findings.length,
    });
    await setStage('detect', 'done');
    await flushProgress();
    await applyPatch();

    if (controller.signal.aborted) throw new Error('Scan cancelled');

    // ---------------- agents ----------------
    currentPhase = 'agents';
    await setStage('agents', 'running');
    stageStart.agents = Date.now();
    const candidates = await orchestrator.run(context);
    context.candidates = candidates;
    patch.stats = {
      ...(patch.stats ?? {}),
      candidates: candidates.length,
    };
    await storage.saveFindings(scanId, candidates);
    await flushProgress();
    await applyPatch();
    await setStage('agents', 'done');

    if (controller.signal.aborted) throw new Error('Scan cancelled');

    // ---------------- verify ----------------
    currentPhase = 'verify';
    await setStage('verify', 'running');
    stageStart.verify = Date.now();
    const verification = await verifier.run(context);
    context.allFindings = verification.findings;
    context.confirmed = verification.confirmed;
    context.rejected = verification.rejected;
    patch.stats = {
      ...(patch.stats ?? {}),
      confirmed: verification.confirmed.length,
      rejected: verification.rejected.length,
      candidates: verification.findings.length,
    };
    patch.verification = verification.stats;
    await storage.saveFindings(scanId, verification.findings);
    await flushProgress();
    await applyPatch();
    await setStage('verify', 'done');

    if (controller.signal.aborted) throw new Error('Scan cancelled');

    // ---------------- report ----------------
    currentPhase = 'report';
    await setStage('report', 'running');
    stageStart.report = Date.now();
    // The reporter needs the fully patched scan record (source, stats, scanners, LLM).
    context.scan = (await storage.getScan(scanId)) ?? context.scan;
    if (config.enableFixer) {
      await fixer.run(context);
      await storage.saveFindings(scanId, context.allFindings);
      context.scan = (await storage.getScan(scanId)) ?? context.scan;
    }
    const report = await reporter.run(context);
    await storage.saveReport(scanId, report.markdown);
    patch.riskScore = report.riskScore;
    patch.grade = report.grade;
    patch.reportAvailable = true;
    patch.reportCounts = report.counts;

    await flushProgress();
    await applyPatch();
    await setStage('report', 'done');
    progress({ agent: 'Pipeline', status: 'done', message: 'Audit completed successfully' });
    await flushProgress();
    await applyPatch();

    const finalScan = await storage.updateScan(scanId, {
      status: 'completed',
      stages: { ...stages, report: 'done' },
      finishedAt: new Date().toISOString(),
      stageTimings,
      cacheStats: await getCacheStats(),
    });
    publish(scanId, 'complete', {
      scan: {
        id: scanId,
        status: finalScan.status,
        stats: finalScan.stats,
        riskScore: finalScan.riskScore,
        grade: finalScan.grade,
        reportAvailable: true,
      },
    });
  } catch (error) {
    const cancelled = controller.signal.aborted || /cancelled/i.test(error?.message ?? '');
    const status = cancelled ? 'canceled' : 'failed';
    const message = cancelled ? 'Scan cancelled' : safeError(error);
    stages = { ...stages, [currentPhase]: cancelled ? 'canceled' : 'error' };
    try {
      await flushProgress();
      await storage.updateScan(scanId, {
        status,
        stages,
        error: message,
        finishedAt: new Date().toISOString(),
      });
      if (!cancelled) {
        progress({ agent: 'Pipeline', status: 'error', message: `Audit failed: ${message}` });
        await flushProgress();
        await storage.updateScan(scanId, { status, stages, error: message });
      }
      publish(scanId, status === 'canceled' ? 'canceled' : 'error', { scanId, error: message });
    } catch (stateError) {
      console.warn(`[pipeline] failed to persist terminal state: ${safeError(stateError)}`);
    }
    if (!cancelled) console.error(`[pipeline] ${scanId} failed: ${safeError(error)}`);
  } finally {
    // Mandatory cleanup: the cloned/extracted repository never outlives the scan.
    if (repository?.cleanup) {
      try {
        await repository.cleanup();
      } catch (error) {
        console.warn(`[pipeline] temp cleanup failed: ${safeError(error)}`);
      }
    }
    clearAbort(scanId);
    context.index = null;
    buffer = null;
  }
}

export { PHASES };
