import fs from 'node:fs/promises';
import path from 'node:path';
import crypto from 'node:crypto';
import { config } from './config.js';
import { FindingSchema, sortFindings } from './schema.js';
import { nowIso } from './utils.js';

const SCAN_ID = /^scan_[a-z0-9_]{6,80}$/i;

/**
 * JSON-on-disk storage abstraction. Everything the app persists goes through
 * this class, so a MongoDB adapter can replace it without touching agents.
 */
export class JsonStorage {
  constructor(dataDir = config.dataDir) {
    this.dataDir = dataDir;
    this.scansDir = path.join(dataDir, 'scans');
    this.writeChains = new Map();
  }

  async init() {
    await fs.mkdir(this.scansDir, { recursive: true });
  }

  scanDir(id) {
    if (!SCAN_ID.test(id ?? '')) throw new Error('Invalid scan id');
    return path.join(this.scansDir, id);
  }

  async ensureScanDir(id) {
    const dir = this.scanDir(id);
    await fs.mkdir(path.join(dir, 'raw'), { recursive: true });
    return dir;
  }

  async atomicWrite(file, content) {
    const dir = path.dirname(file);
    const temp = path.join(dir, `.${path.basename(file)}.${crypto.randomBytes(4).toString('hex')}.tmp`);
    await fs.writeFile(temp, content, 'utf8');
    await fs.rename(temp, file);
  }

  /** Serialize writes per scan so SSE progress updates cannot clobber each other. */
  withLock(id, task) {
    const previous = this.writeChains.get(id) ?? Promise.resolve();
    const next = previous.catch(() => {}).then(task);
    this.writeChains.set(id, next.finally(() => {
      if (this.writeChains.get(id) === next) this.writeChains.delete(id);
    }));
    return next;
  }

  async createScan({ source, llm = null }) {
    const id = `scan_${Date.now().toString(36)}_${crypto.randomBytes(4).toString('hex')}`;
    await this.ensureScanDir(id);
    const scan = {
      id,
      createdAt: nowIso(),
      updatedAt: nowIso(),
      status: 'queued',
      source,
      stages: {
        ingest: 'pending',
        recon: 'pending',
        detect: 'pending',
        agents: 'pending',
        verify: 'pending',
        report: 'pending',
      },
      stack: null,
      attackSurfaceSummary: null,
      scanners: {},
      llm,
      stats: {
        files: 0,
        bytes: 0,
        rawFindings: 0,
        candidates: 0,
        confirmed: 0,
        rejected: 0,
      },
      riskScore: null,
      grade: null,
      reportAvailable: false,
      error: null,
      progress: [],
    };
    await this.atomicWrite(path.join(this.scanDir(id), 'scan.json'), JSON.stringify(scan, null, 2));
    return scan;
  }

  async getScan(id) {
    try {
      const text = await fs.readFile(path.join(this.scanDir(id), 'scan.json'), 'utf8');
      return JSON.parse(text);
    } catch (error) {
      if (error.code === 'ENOENT') return null;
      throw error;
    }
  }

  async updateScan(id, patch) {
    return this.withLock(id, async () => {
      const scan = await this.getScan(id);
      if (!scan) throw new Error('Scan not found');
      const next = { ...scan, ...patch, updatedAt: nowIso() };
      await this.atomicWrite(path.join(this.scanDir(id), 'scan.json'), JSON.stringify(next, null, 2));
      return next;
    });
  }

  async appendProgress(id, event) {
    return this.withLock(id, async () => {
      const scan = await this.getScan(id);
      if (!scan) return null;
      const seq = (scan.progress.at(-1)?.seq ?? 0) + 1;
      const entry = { seq, ts: nowIso(), ...event };
      scan.progress.push(entry);
      if (scan.progress.length > 800) scan.progress = scan.progress.slice(-800);
      scan.updatedAt = nowIso();
      await this.atomicWrite(path.join(this.scanDir(id), 'scan.json'), JSON.stringify(scan, null, 2));
      return entry;
    });
  }

  async listScans(limit = 30) {
    await this.init();
    const entries = await fs.readdir(this.scansDir, { withFileTypes: true });
    const scans = [];
    for (const entry of entries) {
      if (!entry.isDirectory() || !SCAN_ID.test(entry.name)) continue;
      try {
        const scan = await this.getScan(entry.name);
        if (scan) scans.push(scan);
      } catch {
        // A corrupt scan should not break the dashboard.
      }
    }
    return scans
      .sort((a, b) => String(b.createdAt).localeCompare(String(a.createdAt)))
      .slice(0, limit)
      .map((scan) => ({
        id: scan.id,
        createdAt: scan.createdAt,
        updatedAt: scan.updatedAt,
        status: scan.status,
        source: scan.source,
        stats: scan.stats,
        riskScore: scan.riskScore,
        grade: scan.grade,
        error: scan.error,
      }));
  }

  async saveFindings(id, findings) {
    const dir = await this.ensureScanDir(id);
    const validated = [];
    for (const finding of findings) {
      const parsed = FindingSchema.safeParse(finding);
      if (parsed.success) validated.push(parsed.data);
    }
    const payload = {
      updatedAt: nowIso(),
      findings: sortFindings(validated),
    };
    await this.atomicWrite(path.join(dir, 'findings.json'), JSON.stringify(payload, null, 2));
    return payload;
  }

  async getFindings(id) {
    try {
      const text = await fs.readFile(path.join(this.scanDir(id), 'findings.json'), 'utf8');
      const parsed = JSON.parse(text);
      return (parsed.findings ?? []).filter((finding) => FindingSchema.safeParse(finding).success);
    } catch (error) {
      if (error.code === 'ENOENT') return [];
      throw error;
    }
  }

  async saveReport(id, markdown) {
    const dir = await this.ensureScanDir(id);
    await this.atomicWrite(path.join(dir, 'report.md'), markdown);
  }

  async getReport(id) {
    try {
      return await fs.readFile(path.join(this.scanDir(id), 'report.md'), 'utf8');
    } catch (error) {
      if (error.code === 'ENOENT') return null;
      throw error;
    }
  }

  async saveRaw(id, name, data) {
    const dir = await this.ensureScanDir(id);
    const safeName = String(name).replace(/[^a-z0-9_.-]/gi, '_').slice(0, 80);
    await this.atomicWrite(path.join(dir, 'raw', safeName), JSON.stringify(data, null, 2));
  }

  async getRaw(id, name) {
    const safeName = String(name).replace(/[^a-z0-9_.-]/gi, '_').slice(0, 80);
    try {
      return JSON.parse(await fs.readFile(path.join(this.scanDir(id), 'raw', safeName), 'utf8'));
    } catch (error) {
      if (error.code === 'ENOENT') return null;
      throw error;
    }
  }

  async deleteScan(id) {
    await fs.rm(this.scanDir(id), { recursive: true, force: true, maxRetries: 3 });
  }
}

export const storage = new JsonStorage();
