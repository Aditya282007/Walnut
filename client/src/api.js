/**
 * Thin fetch wrapper for the local API plus presentation helpers.
 * All requests stay same-origin: the Vite dev server proxies /api to Express.
 */

export async function api(path, options = {}) {
  const response = await fetch(path, {
    credentials: 'same-origin',
    ...options,
    headers: {
      Accept: 'application/json',
      ...(options.body && !(options.body instanceof FormData) ? { 'Content-Type': 'application/json' } : {}),
      ...(options.headers ?? {}),
    },
  });
  const contentType = response.headers.get('content-type') ?? '';
  const payload = contentType.includes('application/json') ? await response.json() : await response.text();
  if (!response.ok) {
    const message =
      payload && typeof payload === 'object' ? payload.error ?? 'Request failed' : String(payload).slice(0, 300);
    const error = new Error(message);
    error.status = response.status;
    error.payload = payload;
    throw error;
  }
  return payload;
}

export const SEVERITY_ORDER = ['critical', 'high', 'medium', 'low', 'info'];

export function severityRank(severity) {
  const index = SEVERITY_ORDER.indexOf(severity);
  return index === -1 ? 99 : index;
}

const SOURCE_LABELS = {
  'secrets-agent': 'Secrets & Config',
  'auth-agent': 'Auth & Access',
  'injection-agent': 'Injection',
  'dependency-agent': 'Dependency',
  'osv-scanner': 'OSV',
  semgrep: 'Semgrep',
  gitleaks: 'Gitleaks',
  recon: 'Recon',
  verifier: 'Verifier',
  reporter: 'Reporter',
};

export function sourceLabel(source) {
  return String(source ?? '')
    .split(/\s*\+\s*/)
    .map((token) => SOURCE_LABELS[token] ?? token)
    .filter(Boolean)
    .join(' + ');
}

const STATUS_LABELS = {
  queued: 'Queued',
  running: 'Running',
  completed: 'Completed',
  failed: 'Failed',
  canceled: 'Canceled',
  candidate: 'Candidate',
  confirmed: 'Confirmed',
  rejected: 'Rejected',
  pending: 'Pending',
  started: 'Running',
  done: 'Done',
  error: 'Error',
  warning: 'Warning',
  progress: 'Working',
  ok: 'Ready',
  unavailable: 'Unavailable',
  skipped: 'Skipped',
};

export function statusLabel(status) {
  return STATUS_LABELS[status] ?? status ?? '—';
}

export function formatDate(value) {
  if (!value) return '—';
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return '—';
  return date.toLocaleString(undefined, {
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  });
}

export function formatTime(value) {
  if (!value) return '';
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return '';
  return date.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit', second: '2-digit' });
}

export function formatElapsed(start, end) {
  if (!start) return '';
  const from = new Date(start).getTime();
  const to = end ? new Date(end).getTime() : Date.now();
  const seconds = Math.max(0, Math.round((to - from) / 1000));
  if (seconds < 60) return `${seconds}s`;
  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) return `${minutes}m ${seconds % 60}s`;
  return `${Math.floor(minutes / 60)}h ${minutes % 60}m`;
}

export function formatBytes(bytes) {
  const value = Number(bytes);
  if (!Number.isFinite(value) || value <= 0) return '0 KB';
  if (value < 1024 * 1024) return `${Math.max(1, Math.round(value / 1024))} KB`;
  return `${(value / 1024 / 1024).toFixed(1)} MB`;
}

export function shortRepoName(source) {
  if (!source) return 'Repository';
  if (source.type === 'url' && source.url) {
    return source.url.replace(/^https:\/\/(www\.)?github\.com\//, '').replace(/\.git$/, '');
  }
  return source.displayName ?? source.name ?? 'Uploaded archive';
}

export function repoUrl(source) {
  if (source?.type === 'url' && source.url) return source.url;
  return null;
}

export function phaseLabel(phase) {
  return (
    {
      ingest: 'Ingest',
      recon: 'Recon',
      detect: 'Detect',
      agents: 'Agents',
      verify: 'Verify',
      report: 'Report',
    }[phase] ?? phase
  );
}

export function stageStatus(stages, phase) {
  return stages?.[phase] ?? 'pending';
}

export function formatLocation(finding) {
  if (!finding) return '—';
  if (!finding.lineStart) return finding.file ?? '—';
  return finding.lineEnd && finding.lineEnd !== finding.lineStart
    ? `${finding.file}:${finding.lineStart}-${finding.lineEnd}`
    : `${finding.file}:${finding.lineStart}`;
}

export function findingTitle(finding) {
  if (!finding) return 'Security finding';
  if (finding.title && finding.title.trim()) return finding.title.trim();
  const firstSentence = String(finding.explanation ?? '').split(/(?<=[.!?])\s/)[0];
  if (firstSentence && firstSentence.length <= 160) return firstSentence;
  if (finding.cwe) return `${finding.cwe} finding`;
  return 'Security finding';
}

export function confidencePercent(confidence) {
  const value = Number(confidence);
  if (!Number.isFinite(value)) return 0;
  return Math.max(0, Math.min(100, Math.round(value * 100)));
}

export function compareScans(fromId, toId) {
  return api(`/api/scans/compare?from=${encodeURIComponent(fromId)}&to=${encodeURIComponent(toId)}`);
}

export function sarifUrl(scanId) {
  return `/api/scans/${scanId}/sarif`;
}

export function pdfUrl(scanId) {
  return `/api/scans/${scanId}/report.pdf`;
}
