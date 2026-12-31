import { useState } from 'react';
import {
  api,
  formatBytes,
  formatDate,
  formatElapsed,
  formatTime,
  pdfUrl,
  repoUrl,
  sarifUrl,
  shortRepoName,
} from '../api.js';
import { useScan } from '../useScan.js';
import FindingsList from './FindingsList.jsx';
import ReportView from './ReportView.jsx';
import StatusPill from './StatusPill.jsx';
import Timeline from './Timeline.jsx';

const TABS = [
  { key: 'overview', label: 'Overview' },
  { key: 'findings', label: 'Findings' },
  { key: 'report', label: 'Report' },
];

const SCANNER_LABELS = {
  semgrep: 'Semgrep',
  'semgrep:bundled': 'Semgrep (bundled rules)',
  'semgrep:vibe-code': 'Semgrep (vibe-code rules)',
  gitleaks: 'Gitleaks',
  osv: 'osv-scanner',
};

const SCANNER_INSTALL = {
  semgrep: 'pipx install semgrep  (or: python -m pip install --user semgrep)',
  gitleaks: 'Download the gitleaks binary from github.com/gitleaks/gitleaks and add it to PATH',
  osv: 'go install github.com/google/osv-scanner/v2/cmd/osv-scanner@latest  (or download the v2 binary)',
};

function MetaRow({ label, value }) {
  return (
    <div className="meta-row">
      <dt>{label}</dt>
      <dd>{value ?? '—'}</dd>
    </div>
  );
}

function ScannerRow({ name, info }) {
  const status = info?.status ?? 'not run';
  const available = status === 'ok';
  const unavailable = status === 'unavailable';
  return (
    <div className="tool-row">
      <span
        className={`tool-dot ${available ? 'tool-dot-ok' : unavailable ? 'tool-dot-skip' : 'tool-dot-warn'}`}
        aria-hidden="true"
      />
      <span className="tool-name">{SCANNER_LABELS[name] ?? name}</span>
      <span className="tool-status">
        {available
          ? `${info.findings ?? 0} signal${info.findings === 1 ? '' : 's'}`
          : unavailable
            ? 'not installed'
            : status}
      </span>
      {info?.version ? <code className="tool-version">{String(info.version).split('\n')[0].slice(0, 24)}</code> : null}
    </div>
  );
}

function InstallHint({ name }) {
  const install = SCANNER_INSTALL[name];
  if (!install) return null;
  return (
    <p className="tool-install">
      <span aria-hidden="true">↳</span>
      Install: <code>{install}</code>
    </p>
  );
}

function formatMs(ms) {
  if (!Number.isFinite(ms)) return '—';
  if (ms < 1000) return `${Math.round(ms)}ms`;
  return `${(ms / 1000).toFixed(1)}s`;
}

function StageTimingRow({ phase, seconds }) {
  return (
    <div className="meta-row">
      <dt>{phase}</dt>
      <dd>{seconds != null ? formatMs(seconds * 1000) : '—'}</dd>
    </div>
  );
}

function PerformancePanel({ scan }) {
  const timings = scan.stageTimings ?? {};
  const cache = scan.cacheStats ?? {};
  const llm = scan.llm ?? {};
  const hasTimings = Object.keys(timings).length > 0;
  const totalSeconds =
    Object.values(timings).filter((v) => Number.isFinite(v)).reduce((a, b) => a + b, 0) / 1000;

  return (
    <section className="panel perf-panel" aria-label="Performance">
      <div className="panel-head">
        <div>
          <h2>Performance</h2>
          <p>Stage timings and LLM cache for this audit.</p>
        </div>
      </div>
      <dl>
        {hasTimings ? (
          <>
            <StageTimingRow phase="Ingest" seconds={timings.ingest} />
            <StageTimingRow phase="Recon" seconds={timings.recon} />
            <StageTimingRow phase="Detect" seconds={timings.detect} />
            <StageTimingRow phase="Agents" seconds={timings.agents} />
            <StageTimingRow phase="Verify" seconds={timings.verify} />
            <StageTimingRow phase="Report" seconds={timings.report} />
            <MetaRow label="Total" value={`${totalSeconds.toFixed(1)}s`} />
          </>
        ) : (
          <MetaRow label="Stage timings" value="not recorded" />
        )}
        <MetaRow
          label="LLM cache hits"
          value={cache.enabled !== false ? `${cache.hits ?? 0} hits · ${cache.misses ?? 0} misses` : 'disabled'}
        />
        <MetaRow
          label="LLM models"
          value={
            llm.triageModel || llm.reasonModel
              ? `triage: ${llm.triageModel ?? llm.model}, reason: ${llm.reasonModel ?? llm.model}`
              : llm.model ?? '—'
          }
        />
        <MetaRow label="Cache entries" value={cache.enabled !== false ? `${cache.entries ?? 0}` : '—'} />
      </dl>
    </section>
  );
}

function OverviewPanel({ scan }) {
  const summary = scan.attackSurfaceSummary ?? {};
  const stack = scan.stack ?? {};
  const frameworks = Array.isArray(stack.frameworks) ? stack.frameworks : [];
  const missing = Array.isArray(stack.missingControls) ? stack.missingControls : [];
  const stats = scan.stats ?? {};
  const modelCount = Array.isArray(summary.models) ? summary.models.length : summary.models ?? 0;

  return (
    <div className="overview-grid">
      <Timeline progress={scan.progress ?? []} live={scan.status === 'running'} />

      <div className="side-stack">
        <section className="panel coverage-list" aria-label="Coverage">
          <div className="panel-head">
            <div>
              <h2>Coverage</h2>
              <p>What the audit could actually see.</p>
            </div>
          </div>
          <dl>
            <MetaRow label="Files" value={`${stats.files ?? 0} · ${formatBytes(stats.bytes)}`} />
            <MetaRow label="Routes" value={`${summary.routes ?? 0} parsed`} />
            <MetaRow
              label="Auth coverage"
              value={
                summary.routes
                  ? `${summary.authCoverage ?? 0}% · ${summary.unprotectedRoutes ?? 0} unprotected${
                      summary.sensitiveUnprotected ? ` (${summary.sensitiveUnprotected} sensitive)` : ''
                    }`
                  : 'No Express routes detected'
              }
            />
            <MetaRow label="Models" value={modelCount} />
            <MetaRow label="Backend" value={stack.backend ?? 'not fingerprinted'} />
            <MetaRow label="Database" value={stack.database ?? '—'} />
            <MetaRow label="Auth stack" value={stack.auth ?? '—'} />
            <MetaRow label="Validation" value={stack.validation ?? 'none detected'} />
          </dl>
          {frameworks.length > 0 ? (
            <div className="tag-group">
              <span className="tag-label">Detected</span>
              <div className="tag-row">
                {frameworks.slice(0, 8).map((framework) => (
                  <span className="tag" key={framework}>{framework}</span>
                ))}
              </div>
            </div>
          ) : null}
          {missing.length > 0 ? (
            <div className="tag-group">
              <span className="tag-label">Missing controls</span>
              <div className="tag-row">
                {missing.map((control) => (
                  <span className="tag tag-warn" key={control}>{control}</span>
                ))}
              </div>
            </div>
          ) : null}
          {summary.parseErrors > 0 ? (
            <p className="coverage-warning">
              <span className="coverage-warning-icon" aria-hidden="true">!</span>
              <span>
                {summary.parseErrors} file{summary.parseErrors === 1 ? '' : 's'} could not be parsed; routes in them may be
                missing from auth coverage.
              </span>
            </p>
          ) : null}
        </section>

        <section className="panel tool-list" aria-label="Tooling">
          <div className="panel-head">
            <div>
              <h2>Tooling</h2>
              <p>Unavailable scanners are skipped, never fatal.</p>
            </div>
          </div>
          <div className="tool-list-inner">
            <ScannerRow name="semgrep" info={scan.scanners?.semgrep} />
            {scan.scanners?.semgrep?.status === 'unavailable' && <InstallHint name="semgrep" />}
            {scan.scanners?.['semgrep:vibe-code'] && (
              <>
                <ScannerRow name="semgrep:vibe-code" info={scan.scanners['semgrep:vibe-code']} />
                {scan.scanners['semgrep:vibe-code'].status === 'unavailable' && (
                  <InstallHint name="semgrep" />
                )}
              </>
            )}
            <ScannerRow name="gitleaks" info={scan.scanners?.gitleaks} />
            {scan.scanners?.gitleaks?.status === 'unavailable' && <InstallHint name="gitleaks" />}
            <ScannerRow name="osv" info={scan.scanners?.osv} />
            {scan.scanners?.osv?.status === 'unavailable' && <InstallHint name="osv" />}
            <div className="tool-row">
              <span
                className={`tool-dot ${scan.llm?.available ? 'tool-dot-ok' : 'tool-dot-skip'}`}
                aria-hidden="true"
              />
              <span className="tool-name">LLM</span>
              <span className="tool-status">{scan.llm?.available ? 'available' : 'deterministic only'}</span>
              <code className="tool-version">{scan.llm?.model ?? '—'}</code>
            </div>
          </div>
          {scan.llm?.reason ? <p className="tool-note">{scan.llm.reason}</p> : null}
          <p className="tool-note">
            Git-history secret scanning (gitleaks) is opt-in: set{' '}
            <code>GITLEAKS_GIT_HISTORY=1</code> before starting the server. It does a separate
            full-history clone and respects the same repo size limit.
          </p>
        </section>
        <PerformancePanel scan={scan} />
      </div>
    </div>
  );
}

export default function ScanView({ scanId, onBack }) {
  const { scan, findings, progress, loading, error, connection, refresh } = useScan(scanId);
  const [tab, setTab] = useState('overview');
  const [cancelling, setCancelling] = useState(false);
  const [actionError, setActionError] = useState(null);

  const confirmedCount = findings.filter((finding) => finding.status === 'confirmed').length;
  const rejectedCount = findings.filter((finding) => finding.status === 'rejected').length;
  const risky = scan?.riskScore !== null && scan?.riskScore !== undefined;
  const [fixRescanning, setFixRescanning] = useState(false);
  const [fixRescanId, setFixRescanId] = useState(null);
  const [fixRescanError, setFixRescanError] = useState(null);

  const hasFixes = findings.some(
    (finding) => finding.status === 'confirmed' && Boolean(finding.fixValid && finding.fixDiff),
  );

  const applyFixesAndRescan = async () => {
    if (fixRescanning) return;
    setFixRescanning(true);
    setFixRescanError(null);
    try {
      const response = await api(`/api/scans/${scanId}/fix-and-rescan`, { method: 'POST' });
      setFixRescanId(response.id);
      await refresh();
    } catch (requestError) {
      setFixRescanError(requestError.message);
    } finally {
      setFixRescanning(false);
    }
  };

  const cancel = async () => {
    if (cancelling) return;
    setCancelling(true);
    setActionError(null);
    try {
      await api(`/api/scans/${scanId}/cancel`, { method: 'POST' });
      await refresh();
    } catch (requestError) {
      setActionError(requestError.message);
    } finally {
      setCancelling(false);
    }
  };

  if (loading && !scan) {
    return (
      <div className="scan-view">
        <button type="button" className="back-link" onClick={onBack}>
          <svg viewBox="0 0 16 16" width="14" height="14" aria-hidden="true">
            <path d="M11.25 4L4.75 10.5l6.5 6.5" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" />
          </svg>
          <span>All audits</span>
        </button>
        <div className="panel scan-loading" aria-busy="true">
          <span className="spinner spinner-lg" aria-hidden="true" />
          <p>Loading audit…</p>
        </div>
      </div>
    );
  }

  if (!scan) {
    return (
      <div className="scan-view">
        <button type="button" className="back-link" onClick={onBack}>
          <svg viewBox="0 0 16 16" width="14" height="14" aria-hidden="true">
            <path d="M11.25 4L4.75 10.5l6.5 6.5" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" />
          </svg>
          <span>All audits</span>
        </button>
        <div className="panel empty-state">
          <h2>Audit not found</h2>
          <p>{error ?? 'This scan does not exist or its data was removed.'}</p>
          <button type="button" className="btn" onClick={onBack}>
            Back to dashboard
          </button>
        </div>
      </div>
    );
  }

  const running = scan.status === 'queued' || scan.status === 'running';
  const streamLabel =
    connection === 'live' ? 'Live stream' : connection === 'reconnecting' ? 'Reconnecting' : connection === 'connecting' ? 'Connecting' : 'Stream closed';
  const failed = scan.status === 'failed' || scan.status === 'canceled';
  const activeError = actionError ?? scan.error ?? (scan.status !== 'completed' ? error : null);
  const grade = risky ? scan.grade : null;
  const verdictStatement = running
    ? 'Grade pending — scan in progress'
    : failed
      ? 'Audit did not complete'
      : risky
        ? `${confirmedCount} confirmed issue${confirmedCount === 1 ? '' : 's'}. Grade ${grade}.`
        : 'No confirmed issues. Grade A.';
  const verdictNote = running
    ? 'The grade is assigned once the agents finish and the verifier confirms findings.'
    : failed
      ? 'This audit stopped before verification produced a grade.'
      : risky
        ? `The review covered ${summaryRoutes(scan)} Express routes (${summaryAuth(scan)}% with detected auth) across ${scan.stats?.files ?? 0} analyzed files.`
        : 'The verifier dropped unproven candidates; nothing rose to confirmed.';

  return (
    <div className="scan-view">
      <button type="button" className="back-link" onClick={onBack}>
        <svg viewBox="0 0 16 16" width="14" height="14" aria-hidden="true">
          <path d="M11.25 4L4.75 10.5l6.5 6.5" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" />
        </svg>
        <span>All audits</span>
      </button>

      <section className="scan-header">
        <div className="scan-title-wrap">
          <span className="eyebrow">
            <span className="eyebrow-line" aria-hidden="true" />
            Security audit
          </span>
          <h1>{shortRepoName(scan.source)}</h1>
          <div className="scan-meta-row">
            <StatusPill status={scan.status} dot />
            {repoUrl(scan.source) ? (
              <a className="scan-source-link" href={repoUrl(scan.source)} target="_blank" rel="noreferrer noopener">
                {scan.source.url.replace(/^https:\/\/(www\.)?github\.com\//, '')}
                <span aria-hidden="true">↗</span>
              </a>
            ) : (
              <span className="scan-source-link">{scan.source?.name ?? 'Uploaded archive'}</span>
            )}
            <span className="dot-sep" aria-hidden="true">·</span>
            <span>{formatDate(scan.createdAt)}</span>
            {scan.finishedAt ? (
              <>
                <span className="dot-sep" aria-hidden="true">·</span>
                <span>took {formatElapsed(scan.startedAt ?? scan.createdAt, scan.finishedAt)}</span>
              </>
            ) : null}
            <span className="dot-sep" aria-hidden="true">·</span>
            <code className="scan-id">{scan.id}</code>
          </div>
        </div>

        <div className="scan-header-side">
          <div className="connection-chip" title="Server-sent event stream">
            <span className={`connection-dot connection-${connection}`} aria-hidden="true" />
            {streamLabel}
          </div>
          <div className="scan-actions">
            {running ? (
              <button type="button" className="btn btn-danger btn-sm" onClick={cancel} disabled={cancelling}>
                {cancelling ? 'Cancelling…' : 'Cancel scan'}
              </button>
            ) : null}
            {scan.reportAvailable ? (
              <a className="btn btn-primary btn-sm" href={`/api/scans/${scanId}/report.md`} download>
                Download report
              </a>
            ) : null}
            {scan.reportAvailable ? (
              <a className="btn btn-secondary btn-sm" href={sarifUrl(scanId)} download>
                Download SARIF
              </a>
            ) : null}
            {scan.reportAvailable ? (
              <a className="btn btn-secondary btn-sm" href={pdfUrl(scanId)} download>
                Download PDF
              </a>
            ) : null}
            {!running && hasFixes ? (
              <>
                <button
                  type="button"
                  className="btn btn-primary btn-sm"
                  onClick={applyFixesAndRescan}
                  disabled={fixRescanning}
                >
                  {fixRescanning ? 'Rescanning…' : 'Apply fixes & re-scan'}
                </button>
                <a
                  className="btn btn-secondary btn-sm"
                  href={`/api/scans/${scanId}/patch-bundle`}
                  download
                >
                  Download patch bundle
                </a>
              </>
            ) : null}
            {fixRescanId && (
              <a className="btn btn-success btn-sm" href={`/scan/${fixRescanId}`}>
                View fixed scan
              </a>
            )}
            {fixRescanError ? (
              <span className="inline-error" style={{ marginLeft: 8 }}>{fixRescanError}</span>
            ) : null}
          </div>
        </div>
      </section>

      {activeError ? (
        <div className="inline-error" role="alert">
          <span aria-hidden="true">!</span>
          {activeError}
        </div>
      ) : null}

      {/* Verdict — leads the page */}
      <section className="verdict">
        <div className="verdict-head">
          <div className="verdict-statement">{verdictStatement}</div>
          {running ? (
            <span className="verdict-grade verdict-grade-pending" role="status" aria-label="Grade pending">
              <span className="spinner" aria-hidden="true" />
            </span>
          ) : failed ? null : (
            <span className="verdict-grade" aria-label={`Risk grade ${grade}`}>
              {grade ?? 'A'}
            </span>
          )}
        </div>
        <p className="verdict-note">{verdictNote}</p>
        <div className="verdict-stats">
          <div className="stat-item">
            <span className="stat-value">{scan.stats?.rawFindings ?? 0}</span>
            <span className="stat-label">raw signals</span>
          </div>
          <div className="stat-item">
            <span className="stat-value">{scan.stats?.candidates ?? 0}</span>
            <span className="stat-label">candidates</span>
          </div>
          <div className="stat-item">
            <span className="stat-value">{confirmedCount}</span>
            <span className="stat-label">confirmed</span>
          </div>
          <div className="stat-item">
            <span className="stat-value">{rejectedCount}</span>
            <span className="stat-label">rejected</span>
          </div>
          {risky && (
            <div className="stat-item">
              <span className="stat-value">{scan.riskScore}</span>
              <span className="stat-label">/100 risk</span>
            </div>
          )}
        </div>
      </section>

      <nav className="view-tabs" aria-label="Scan views">
        {TABS.map((item) => (
          <button
            type="button"
            key={item.key}
            className={`view-tab ${tab === item.key ? 'view-tab-active' : ''}`}
            aria-current={tab === item.key ? 'page' : undefined}
            onClick={() => setTab(item.key)}
          >
            {item.label}
            {item.key === 'findings' ? <span className="tab-count">{findings.length}</span> : null}
            {item.key === 'report' && scan.reportAvailable ? <span className="tab-dot" aria-label="report ready" /> : null}
          </button>
        ))}
      </nav>

      {tab === 'overview' ? <OverviewPanel scan={{ ...scan, progress }} /> : null}
      {tab === 'findings' ? <FindingsList findings={findings} loading={loading} /> : null}
      {tab === 'report' ? (
        <ReportView scanId={scanId} ready={Boolean(scan.reportAvailable && scan.status === 'completed')} status={scan.status} />
      ) : null}

      {running ? (
        <p className="scan-footnote">
          Started {formatTime(scan.startedAt ?? scan.createdAt)} · the page updates itself; you can leave and come back.
        </p>
      ) : null}
    </div>
  );
}

function summaryRoutes(scan) {
  return scan.attackSurfaceSummary?.routes ?? 0;
}
function summaryAuth(scan) {
  return scan.attackSurfaceSummary?.authCoverage ?? 0;
}
