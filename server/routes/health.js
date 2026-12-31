import express from 'express';
import { config } from '../config.js';
import { llmStatus } from '../llm.js';
import { scannerHealth } from '../scanners/index.js';
import { queueState } from '../jobs/queue.js';
import { getCacheStats } from '../llm-cache.js';

export const healthRouter = express.Router();

healthRouter.get('/health', async (req, res, next) => {
  try {
    const [llm, scanners] = await Promise.all([llmStatus(), scannerHealth()]);
    const cacheStats = await getCacheStats();
    const scannerAvailable = Object.values(scanners).some((scanner) => scanner.available);
    res.json({
      ok: true,
      version: config.version,
      status: llm.ok && llm.modelPresent ? 'ready' : scannerAvailable ? 'degraded' : 'deterministic-only',
      llm: {
        available: Boolean(llm.ok),
        model: config.llm.model,
        triageModel: config.llm.triageModel ?? null,
        reasonModel: config.llm.reasonModel ?? null,
        modelPresent: Boolean(llm.modelPresent),
        error: llm.error ?? null,
        keepAlive: config.llm.keepAlive,
        concurrency: config.llm.concurrency,
        numCtx: config.llm.numCtx,
        promptVersion: config.llm.promptVersion,
      },
      cache: cacheStats,
      scanners,
      queue: queueState(),
      sampleRepoUrl: config.sampleRepoUrl,
      limits: {
        maxZipBytes: config.limits.maxZipBytes,
        maxRepoFiles: config.limits.maxRepoFiles,
        maxFileBytes: config.limits.maxFileBytes,
      },
    });
  } catch (error) {
    next(error);
  }
});

healthRouter.get('/meta', (req, res) => {
  res.json({
    version: config.version,
    sampleRepoUrl: config.sampleRepoUrl,
    model: config.llm.model,
    fixerEnabled: config.enableFixer,
    limits: {
      maxZipBytes: config.limits.maxZipBytes,
      maxUncompressedBytes: config.limits.maxUncompressedBytes,
      maxZipFiles: config.limits.maxZipFiles,
    },
  });
});
