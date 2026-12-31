import { storage } from '../storage.js';
import { abortScan, publish } from '../events.js';
import { safeError } from '../utils.js';
import { runPipeline } from './pipeline.js';

const pending = [];
const MAX_PENDING = 3;
let active = null;
let activeScanId = null;

function pump() {
  if (active || pending.length === 0) return;
  const job = pending.shift();
  active = runPipeline(job.scanId, { source: job.source, buffer: job.buffer })
    .catch((error) => console.error(`[queue] job ${job.scanId} crashed: ${safeError(error)}`))
    .finally(() => {
      active = null;
      activeScanId = null;
      job.buffer = null;
      setImmediate(pump);
    });
  activeScanId = job.scanId;
}

export function enqueueScan({ scanId, source, buffer }) {
  if (pending.length >= MAX_PENDING) {
    throw new Error('Scan queue is full; wait for a running scan to finish');
  }
  pending.push({ scanId, source, buffer });
  setImmediate(pump);
  return { queued: true, position: pending.length + (active ? 1 : 0) };
}

export async function cancelScan(scanId) {
  const pendingIndex = pending.findIndex((job) => job.scanId === scanId);
  if (pendingIndex >= 0) {
    pending.splice(pendingIndex, 1);
    await storage.updateScan(scanId, {
      status: 'canceled',
      error: 'Scan cancelled while queued',
      finishedAt: new Date().toISOString(),
    });
    publish(scanId, 'canceled', { scanId, error: 'Scan cancelled while queued' });
    return true;
  }
  if (activeScanId === scanId) {
    return abortScan(scanId);
  }
  return false;
}

export function queueState() {
  return {
    active: activeScanId,
    pending: pending.map((job) => job.scanId),
    maxPending: MAX_PENDING,
  };
}

/** Mark stale queued/running scans as failed after a restart. */
export async function recoverInterruptedScans() {
  const scans = await storage.listScans(100);
  let recovered = 0;
  for (const scan of scans) {
    if (scan.status === 'running' || scan.status === 'queued') {
      await storage.updateScan(scan.id, {
        status: 'failed',
        error: 'Server restarted before the scan completed. Please resubmit.',
        finishedAt: new Date().toISOString(),
      });
      recovered += 1;
    }
  }
  return recovered;
}

export const queueInternals = { pending, getActive: () => activeScanId };
