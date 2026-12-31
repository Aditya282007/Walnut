import express from 'express';
import multer from 'multer';
import path from 'node:path';
import { z } from 'zod';
import { config } from '../config.js';
import { storage } from '../storage.js';
import {
  FindingsQuerySchema,
  ScanIdSchema,
  UrlScanRequestSchema,
  normalizeGitHubUrl,
} from '../schema.js';
import { llmStatus } from '../llm.js';
import { enqueueScan, cancelScan, queueState } from '../jobs/queue.js';
import { subscribe } from '../events.js';
import { safeError } from '../utils.js';

export const scansRouter = express.Router();

const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: config.limits.maxZipBytes, files: 1, fields: 5 },
});

const ZIP_MAGIC = new Set(['504b0304', '504b0506', '504b0708']);

function validateScanId(req, res, next) {
  const parsed = ScanIdSchema.safeParse(req.params.id);
  if (!parsed.success) return res.status(400).json({ error: 'Invalid scan id' });
  req.scanId = parsed.data;
  next();
}

async function createScan(source) {
  if (queueState().pending.length >= 3) {
    const error = new Error('Scan queue is full. Wait for the running scans to finish.');
    error.status = 429;
    throw error;
  }
  const llm = await llmStatus();
  const scan = await storage.createScan({
    source,
    llm: {
      available: Boolean(llm.ok && llm.modelPresent),
      model: config.llm.model,
      reason: llm.error ?? null,
    },
  });
  return scan;
}

// audit-ignore: local-only control API; the server refuses non-loopback hosts and restricts CORS origins.
scansRouter.post('/scans', async (req, res, next) => {
  try {
    const body = UrlScanRequestSchema.parse(req.body ?? {});
    const { url, branch } = normalizeGitHubUrl(body.url);
    const scan = await createScan({ type: 'url', url, branch });
    enqueueScan({ scanId: scan.id, source: scan.source, buffer: null });
    res.status(202).json({ id: scan.id, status: 'queued', eventsUrl: `/api/scans/${scan.id}/events` });
  } catch (error) {
    next(error);
  }
});

// audit-ignore: local-only control API; the server refuses non-loopback hosts and restricts CORS origins.
scansRouter.post('/scans/upload', (req, res, next) => {
  upload.single('file')(req, res, async (uploadError) => {
    if (uploadError) return next(uploadError);
    try {
      if (!req.file) return res.status(400).json({ error: 'A ZIP file is required (field name: file)' });
      const original = path.basename(String(req.file.originalname ?? 'upload.zip')).slice(0, 120);
      if (!/\.zip$/i.test(original)) {
        return res.status(400).json({ error: 'Only .zip archives are accepted' });
      }
      const magic = req.file.buffer.subarray(0, 4).toString('hex');
      if (!ZIP_MAGIC.has(magic)) {
        return res.status(400).json({ error: 'File is not a valid ZIP archive' });
      }
      const scan = await createScan({
        type: 'zip',
        name: original,
        size: req.file.size,
      });
      enqueueScan({ scanId: scan.id, source: scan.source, buffer: req.file.buffer });
      req.file.buffer = null;
      res.status(202).json({ id: scan.id, status: 'queued', eventsUrl: `/api/scans/${scan.id}/events` });
    } catch (error) {
      next(error);
    }
  });
});

// audit-ignore: local-only scan API; loopback-only server with restricted CORS.
scansRouter.get('/scans', async (req, res, next) => {
  try {
    const limit = z.coerce.number().int().min(1).max(100).catch(30).parse(req.query.limit);
    res.json({ scans: await storage.listScans(limit) });
  } catch (error) {
    next(error);
  }
});

// audit-ignore: local-only scan API; loopback-only server with restricted CORS.
scansRouter.get('/scans/:id', validateScanId, async (req, res, next) => {
  try {
    const scan = await storage.getScan(req.scanId);
    if (!scan) return res.status(404).json({ error: 'Scan not found' });
    const progress = (scan.progress ?? []).slice(-500);
    res.json({ ...scan, progress });
  } catch (error) {
    next(error);
  }
});

// audit-ignore: local-only scan API; loopback-only server with restricted CORS.
scansRouter.get('/scans/:id/findings', validateScanId, async (req, res, next) => {
  try {
    const scan = await storage.getScan(req.scanId);
    if (!scan) return res.status(404).json({ error: 'Scan not found' });
    const query = FindingsQuerySchema.parse(req.query ?? {});
    const all = await storage.getFindings(req.scanId);
    let findings = all;
    if (query.severity) findings = findings.filter((finding) => finding.severity === query.severity);
    if (query.status) findings = findings.filter((finding) => finding.status === query.status);
    if (query.q) {
      const needle = query.q.toLowerCase();
      findings = findings.filter((finding) =>
        [finding.title, finding.file, finding.explanation, finding.cwe, finding.source]
          .filter(Boolean)
          .some((value) => String(value).toLowerCase().includes(needle)),
      );
    }
    const counts = all.reduce(
      (accumulator, finding) => {
        accumulator.bySeverity[finding.severity] = (accumulator.bySeverity[finding.severity] ?? 0) + 1;
        accumulator.byStatus[finding.status] = (accumulator.byStatus[finding.status] ?? 0) + 1;
        return accumulator;
      },
      { bySeverity: {}, byStatus: {} },
    );
    res.json({ findings, total: all.length, filtered: findings.length, counts });
  } catch (error) {
    next(error);
  }
});

// audit-ignore: local-only scan API; loopback-only server with restricted CORS.
scansRouter.get('/scans/:id/report', validateScanId, async (req, res, next) => {
  try {
    const scan = await storage.getScan(req.scanId);
    if (!scan) return res.status(404).json({ error: 'Scan not found' });
    const markdown = await storage.getReport(req.scanId);
    if (!markdown) {
      return res.status(404).json({ error: scan.status === 'completed' ? 'Report not found' : 'Report not ready' });
    }
    res.setHeader('Cache-Control', 'no-store');
    res.json({ markdown, riskScore: scan.riskScore, grade: scan.grade });
  } catch (error) {
    next(error);
  }
});

// audit-ignore: local-only scan API; loopback-only server with restricted CORS.
scansRouter.get('/scans/:id/report.md', validateScanId, async (req, res, next) => {
  try {
    const markdown = await storage.getReport(req.scanId);
    if (!markdown) return res.status(404).json({ error: 'Report not ready' });
    res.setHeader('Content-Type', 'text/markdown; charset=utf-8');
    res.setHeader('Content-Disposition', `attachment; filename="walnut-report-${req.scanId}.md"`);
    res.setHeader('Cache-Control', 'no-store');
    res.send(markdown);
  } catch (error) {
    next(error);
  }
});

// audit-ignore: local-only control API; the server refuses non-loopback hosts and restricts CORS origins.
scansRouter.post('/scans/:id/cancel', validateScanId, async (req, res, next) => {
  try {
    const scan = await storage.getScan(req.scanId);
    if (!scan) return res.status(404).json({ error: 'Scan not found' });
    const cancelled = await cancelScan(req.scanId);
    if (!cancelled) return res.status(409).json({ error: 'Scan is not running or queued' });
    res.status(202).json({ cancelled: true });
  } catch (error) {
    next(error);
  }
});

/**
 * Server-Sent Events. Stored progress is replayed first, then live events are
 * streamed. The connection closes after a terminal event.
 */
// audit-ignore: local-only scan API; loopback-only server with restricted CORS.
scansRouter.get('/scans/:id/events', validateScanId, async (req, res, next) => {
  let scan;
  try {
    scan = await storage.getScan(req.scanId);
  } catch (error) {
    return next(error);
  }
  if (!scan) return res.status(404).json({ error: 'Scan not found' });

  res.status(200);
  res.setHeader('Content-Type', 'text/event-stream; charset=utf-8');
  res.setHeader('Cache-Control', 'no-cache, no-transform');
  res.setHeader('Connection', 'keep-alive');
  res.setHeader('X-Accel-Buffering', 'no');
  res.flushHeaders();

  let replaying = true;
  let closed = false;
  let lastSeq = 0;
  let heartbeat = null;
  const buffered = [];

  const send = (eventName, data) => {
    if (closed) return;
    res.write(`event: ${eventName}\ndata: ${JSON.stringify(data)}\n\n`);
  };

  const terminal = (event) => {
    if (event.type === 'complete') {
      send('complete', event.scan ?? { scanId: req.scanId, status: 'completed' });
    } else if (event.type === 'error') {
      send('error', { scanId: req.scanId, error: event.error ?? 'Scan failed' });
    } else if (event.type === 'canceled') {
      send('canceled', { scanId: req.scanId, error: event.error ?? 'Scan cancelled' });
    }
    cleanup();
    if (!res.writableEnded) res.end();
  };

  const forward = (event) => {
    if (event.type === 'progress') {
      if (typeof event.seq === 'number') {
        if (event.seq <= lastSeq) return;
        lastSeq = event.seq;
      }
      send('progress', event);
      return;
    }
    if (['complete', 'error', 'canceled'].includes(event.type)) {
      setTimeout(() => terminal(event), 25);
    }
  };

  const unsubscribe = subscribe(req.scanId, (event) => {
    if (replaying) buffered.push(event);
    else forward(event);
  });

  function cleanup() {
    if (closed) return;
    closed = true;
    if (heartbeat) clearInterval(heartbeat);
    unsubscribe();
  }

  try {
    send('snapshot', {
      id: scan.id,
      status: scan.status,
      stats: scan.stats,
      scanners: scan.scanners,
      llm: scan.llm,
      stages: scan.stages,
    });
    for (const entry of (scan.progress ?? []).slice(-500)) {
      lastSeq = Math.max(lastSeq, entry.seq ?? 0);
      send('progress', entry);
    }
    replaying = false;
    for (const event of buffered) forward(event);

    if (['completed', 'failed', 'canceled'].includes(scan.status)) {
      if (scan.status === 'completed') {
        send('complete', { scan: { id: scan.id, status: scan.status, stats: scan.stats, riskScore: scan.riskScore, grade: scan.grade, reportAvailable: scan.reportAvailable } });
      } else {
        send(scan.status === 'canceled' ? 'canceled' : 'error', { scanId: scan.id, error: scan.error });
      }
      cleanup();
      return res.end();
    }

    heartbeat = setInterval(() => {
      if (!closed && !res.writableEnded) res.write(': heartbeat\n\n');
    }, 15_000);
    heartbeat.unref?.();
  } catch (error) {
    cleanup();
    if (!res.writableEnded) res.end();
    if (!res.headersSent) next(error);
  }

  req.on('close', cleanup);
  return undefined;
});

export const scansRouterInternals = { createScan, validateScanId, ZIP_MAGIC, safeError };
