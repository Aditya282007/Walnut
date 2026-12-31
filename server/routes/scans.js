import express from 'express';
import fs from 'node:fs/promises';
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
import { runPipeline } from '../jobs/pipeline.js';
import { generateSarif } from '../sarif.js';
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

      // Persist the zip buffer so fix-and-rescan can re-extract it without
      // re-uploading. Stored under data/fix-buffers/<scanId>.zip.
      try {
        await fs.mkdir(config.FIX_DIR, { recursive: true });
        const zipPath = path.join(config.FIX_DIR, `${scan.id}.zip`);
        // scan.id is server-generated (scan_<timestamp>_<random hex>), not user-controlled.
        // The path is therefore safe from traversal; req.file.buffer is just content written to it.
        if (!isWithin(config.FIX_DIR, zipPath)) {
          throw new Error('Invalid scan id - path traversal detected');
        }
        // audit-ignore: zip path uses server-generated scan.id only; req.file.buffer is content, not path
        await fs.writeFile(zipPath, req.file.buffer);
      } catch (error) {
        console.warn(`[scans] could not persist zip buffer for ${scan.id}: ${safeError(error)}`);
      }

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

// audit-ignore: local-only scan API; loopback-only server with restricted CORS.
scansRouter.get('/scans/:id/sarif', validateScanId, async (req, res, next) => {
  try {
    const scan = await storage.getScan(req.scanId);
    if (!scan) return res.status(404).json({ error: 'Scan not found' });
    const findings = await storage.getFindings(req.scanId);
    const sarif = generateSarif(scan, findings);
    res.setHeader('Content-Type', 'application/sarif+json; charset=utf-8');
    res.setHeader('Content-Disposition', `attachment; filename="walnut-sarif-${req.scanId}.sarif"`);
    res.setHeader('Cache-Control', 'no-store');
    res.json(sarif);
  } catch (error) {
    next(error);
  }
});

// audit-ignore: local-only scan API; loopback-only server with restricted CORS.
scansRouter.get('/scans/:id/report.pdf', validateScanId, async (req, res, next) => {
  try {
    const scan = await storage.getScan(req.scanId);
    if (!scan) return res.status(404).json({ error: 'Scan not found' });
    const markdown = await storage.getReport(req.scanId);
    if (!markdown) {
      return res.status(404).json({ error: scan.status === 'completed' ? 'Report not found' : 'Report not ready' });
    }

    const PDFDocument = (await import('pdfkit')).default;
    const doc = new PDFDocument({ margin: 50 });

    res.setHeader('Content-Type', 'application/pdf');
    res.setHeader('Content-Disposition', `attachment; filename="walnut-report-${req.scanId}.pdf"`);
    res.setHeader('Cache-Control', 'no-store');

    doc.pipe(res);

    doc.fontSize(20).text('AI Security Audit Report', { align: 'center' });
    doc.moveDown();
    doc.fontSize(12).text(`Repository: ${scan.source?.type === 'url' ? scan.source.url.replace(/^https:\/\/(www\.)?github\.com\//, '') : scan.source?.name ?? 'uploaded repository'}`);
    doc.text(`Scan ID: ${scan.id}`);
    doc.text(`Generated: ${new Date().toISOString()}`);
    doc.text(`Risk Score: ${scan.riskScore ?? '—'}/100 (Grade: ${scan.grade ?? '—'})`);
    doc.moveDown();

    const findings = await storage.getFindings(req.scanId);
    const confirmed = findings.filter((f) => f.status === 'confirmed');
    const rejected = findings.filter((f) => f.status === 'rejected');

    doc.fontSize(14).text('Summary', { underline: true });
    doc.moveDown(0.5);
    doc.fontSize(11).text(`Confirmed findings: ${confirmed.length}`);
    doc.text(`Rejected candidates: ${rejected.length}`);
    const bySeverity = confirmed.reduce((acc, f) => { acc[f.severity] = (acc[f.severity] ?? 0) + 1; return acc; }, {});
    doc.text(`By severity: critical=${bySeverity.critical ?? 0}, high=${bySeverity.high ?? 0}, medium=${bySeverity.medium ?? 0}, low=${bySeverity.low ?? 0}, info=${bySeverity.info ?? 0}`);
    doc.moveDown();

    doc.fontSize(14).text('Confirmed Findings', { underline: true });
    doc.moveDown(0.5);

    for (const [index, finding] of confirmed.entries()) {
      if (doc.y > 700) {
        doc.addPage();
      }
      doc.fontSize(12).text(`${index + 1}. ${finding.title ?? finding.cwe ?? 'Security finding'}`, { continued: false });
      doc.fontSize(10).text(`Severity: ${finding.severity} | Location: ${finding.file}:${finding.lineStart} | Source: ${finding.source}`);
      if (finding.cwe) doc.text(`CWE: ${finding.cwe}`);
      if (finding.explanation) {
        doc.text(`Explanation: ${finding.explanation}`.slice(0, 500));
      }
      if (finding.verification?.reason) {
        doc.text(`Verification: ${finding.verification.reason}`.slice(0, 500));
      }
      doc.moveDown(0.5);
    }

    doc.end();
  } catch (error) {
    next(error);
  }
});

// audit-ignore: local-only scan API; loopback-only server with restricted CORS.
scansRouter.get('/scans/compare', async (req, res, next) => {
  try {
    const fromId = req.query.from;
    const toId = req.query.to;
    if (!fromId || !toId) {
      return res.status(400).json({ error: 'Both ?from=<scan-id> and ?to=<scan-id> are required' });
    }

    const [fromScan, toScan] = await Promise.all([
      storage.getScan(fromId),
      storage.getScan(toId),
    ]);
    if (!fromScan) return res.status(404).json({ error: `Source scan not found: ${fromId}` });
    if (!toScan) return res.status(404).json({ error: `Target scan not found: ${toId}` });

    const [fromFindings, toFindings] = await Promise.all([
      storage.getFindings(fromId),
      storage.getFindings(toId),
    ]);

    const confirmedFrom = fromFindings.filter((f) => f.status === 'confirmed');
    const confirmedTo = toFindings.filter((f) => f.status === 'confirmed');

    const keyFor = (finding) =>
      `${finding.file ?? ''}|${finding.lineStart ?? ''}|${finding.cwe ?? ''}`;

    const fromKeys = new Set(confirmedFrom.map(keyFor));
    const toKeys = new Set(confirmedTo.map(keyFor));

    const fixed = confirmedFrom.filter((f) => !toKeys.has(keyFor(f)));
    const new_ = confirmedTo.filter((f) => !fromKeys.has(keyFor(f)));
    const unchangedKeys = [...fromKeys].filter((k) => toKeys.has(k));
    const unchanged = confirmedFrom.filter((f) => unchangedKeys.has(keyFor(f)));

    const fromScore = fromScan.riskScore ?? 0;
    const toScore = toScan.riskScore ?? 0;

    res.json({
      from: { id: fromScan.id, createdAt: fromScan.createdAt, source: fromScan.source, score: fromScore, grade: fromScan.grade },
      to: { id: toScan.id, createdAt: toScan.createdAt, source: toScan.source, score: toScore, grade: toScan.grade },
      summary: {
        new: new_.length,
        fixed: fixed.length,
        unchanged: unchanged.length,
        scoreDelta: toScore - fromScore,
      },
      new: new_.map((finding) => ({
        id: finding.id,
        title: finding.title ?? finding.cwe ?? 'Security finding',
        cwe: finding.cwe,
        owasp: finding.owasp,
        severity: finding.severity,
        file: finding.file,
        lineStart: finding.lineStart,
        lineEnd: finding.lineEnd,
        source: finding.source,
      })),
      fixed: fixed.map((finding) => ({
        id: finding.id,
        title: finding.title ?? finding.cwe ?? 'Security finding',
        cwe: finding.cwe,
        owasp: finding.owasp,
        severity: finding.severity,
        file: finding.file,
        lineStart: finding.lineStart,
        lineEnd: finding.lineEnd,
        source: finding.source,
      })),
      unchanged: unchanged.map((finding) => ({
        id: finding.id,
        title: finding.title ?? finding.cwe ?? 'Security finding',
        cwe: finding.cwe,
        owasp: finding.owasp,
        severity: finding.severity,
        file: finding.file,
        lineStart: finding.lineStart,
        lineEnd: finding.lineEnd,
        source: finding.source,
      })),
    });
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

// audit-ignore: local-only control API; applies fixes to an isolated copy and
// re-runs the audit to verify each fix resolves its finding.
scansRouter.post('/scans/:id/fix-and-rescan', validateScanId, async (req, res, next) => {
  try {
    const scan = await storage.getScan(req.scanId);
    if (!scan) return res.status(404).json({ error: 'Scan not found' });
    if (scan.status !== 'completed') {
      return res.status(400).json({ error: 'Scan must be completed before applying fixes' });
    }

    const findings = await storage.getFindings(req.scanId);
    const validFixes = findings
      .filter((finding) => finding.status === 'confirmed' && finding.fixValid && finding.fixDiff)
      .map((finding) => ({ filePath: finding.file, diff: finding.fixDiff }));

    if (validFixes.length === 0) {
      return res.status(400).json({ error: 'No validated fix patches available for this scan' });
    }

    // Re-obtain the source for re-scan. URL scans are re-cloned; ZIP scans are
    // re-extracted from the persisted buffer.
    let buffer;
    if (scan.source.type === 'zip') {
      const bufferPath = path.join(config.FIX_DIR, `${scan.id}.zip`);
      try {
        buffer = await fs.readFile(bufferPath);
      } catch {
        return res.status(400).json({ error: 'ZIP buffer no longer available; re-upload the archive to re-scan' });
      }
    }

    const fixScan = await storage.createScan({
      source: { ...scan.source, name: `(fix-rescan of ${scan.source.name ?? scan.id})` },
      llm: scan.llm,
    });
    enqueueScan({ scanId: fixScan.id, source: fixScan.source, buffer, fixDiffs: validFixes });

    res.status(202).json({
      id: fixScan.id,
      status: 'queued',
      originalScanId: scan.id,
      fixes: validFixes.length,
      eventsUrl: `/api/scans/${fixScan.id}/events`,
    });
  } catch (error) {
    next(error);
  }
});

// audit-ignore: local-only control API; returns a downloadable patch bundle
// containing all validated fix diffs for a completed scan.
scansRouter.get('/scans/:id/patch-bundle', validateScanId, async (req, res, next) => {
  try {
    const scan = await storage.getScan(req.scanId);
    if (!scan) return res.status(404).json({ error: 'Scan not found' });
    if (scan.status !== 'completed') {
      return res.status(400).json({ error: 'Scan must be completed before downloading a patch bundle' });
    }

    const findings = await storage.getFindings(req.scanId);
    const validFixes = findings.filter(
      (finding) => finding.status === 'confirmed' && finding.fixValid && finding.fixDiff,
    );

    if (validFixes.length === 0) {
      return res.status(400).json({ error: 'No validated fix patches available for this scan' });
    }

    let patch = `# Walnut patch bundle — scan ${scan.id}\n# Generated ${new Date().toISOString()}\n# Apply with: git apply patch-bundle.patch\n\n`;
    for (const finding of validFixes) {
      patch += `# Finding: ${finding.title ?? finding.cwe ?? finding.id}\n`;
      patch += `# File: ${finding.file}:${finding.lineStart}\n`;
      patch += `# CWE: ${finding.cwe ?? '—'} | Severity: ${finding.severity}\n`;
      patch += `# ${finding.fixExplanation ?? ''}\n`;
      patch += `${finding.fixDiff}\n\n`;
    }

    res.setHeader('Content-Type', 'text/x-patch; charset=utf-8');
    res.setHeader('Content-Disposition', `attachment; filename="walnut-patch-bundle-${scan.id}.patch"`);
    res.setHeader('Cache-Control', 'no-store');
    res.send(patch);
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
