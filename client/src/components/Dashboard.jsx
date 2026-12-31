import { useCallback, useEffect, useState } from 'react';
import { api, formatDate, shortRepoName, statusLabel } from '../api.js';
import SubmitPanel from './SubmitPanel.jsx';
import StatusPill from './StatusPill.jsx';

const ACTIVE = new Set(['queued', 'running']);

const PIPELINE_STEPS = [
  { index: '01', title: 'Ingest & isolate', desc: 'Clone or unzip into a temp directory with strict path, size and file-count guards.' },
  { index: '02', title: 'Detect', desc: 'Semgrep, Gitleaks and OSV when installed; deterministic parsers fill the gaps.' },
  { index: '03', title: 'Reason', desc: 'Secrets, auth, injection and dependency agents inspect only relevant code.' },
  { index: '04', title: 'Verify & report', desc: 'A taint-aware verifier drops unproven candidates, then writes a graded report.' },
];

function gradeTone(grade) {
  if (!grade) return 'none';
  return String(grade).toLowerCase();
}

export default function Dashboard({ health, onNavigate }) {
  const [scans, setScans] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [compareFrom, setCompareFrom] = useState('');
  const [compareTo, setCompareTo] = useState('');

  const load = useCallback(async ({ quiet = false } = {}) => {
    if (!quiet) setLoading(true);
    try {
      const data = await api('/api/scans?limit=12');
      setScans(Array.isArray(data.scans) ? data.scans : []);
      setError(null);
    } catch (requestError) {
      setError(requestError.message);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  const hasActive = scans.some((scan) => ACTIVE.has(scan.status));
  useEffect(() => {
    if (!hasActive) return undefined;
    const timer = setInterval(() => load({ quiet: true }), 5000);
    return () => clearInterval(timer);
  }, [hasActive, load]);

  const activeCount = scans.filter((scan) => ACTIVE.has(scan.status)).length;

  return (
    <div className="dashboard">
      <section className="hero">
        <div className="hero-copy">
          <span className="eyebrow">
            <span className="eyebrow-line" aria-hidden="true" />
            Agentic application security
          </span>
          <h1>
            Audit your codebase.
            <br />
            <em>Verdicts backed by real evidence.</em>
          </h1>
          <p>
            Point Walnut at a GitHub repository or a ZIP archive. Scanners surface raw signals,
            specialist agents read the code, and a verifier traces every candidate before it
            reaches your report.
          </p>
          <ul className="hero-points">
            <li>Express routes, middleware and auth coverage mapped with ASTs</li>
            <li>False positives rejected and retained with an audit reason</li>
            <li>Local Ollama model — no source code leaves this machine</li>
          </ul>
        </div>
      </section>

      <SubmitPanel
        health={health}
        onStarted={(id) => onNavigate(`/scan/${id}`)}
      />

      <section className="recent" aria-labelledby="recent-title">
        <div className="section-head">
          <div>
            <h2 id="recent-title">Recent audits</h2>
            <p>{activeCount > 0 ? `${activeCount} audit${activeCount === 1 ? '' : 's'} in progress.` : 'Scans are stored locally under data/scans.'}</p>
          </div>
          <button type="button" className="btn btn-ghost btn-sm" onClick={() => load()} disabled={loading}>
            <svg viewBox="0 0 16 16" width="13" height="13" aria-hidden="true">
              <path
                d="M13.2 8a5.2 5.2 0 1 1-1.6-3.7M13.4 2.6v3.6H9.8"
                fill="none"
                stroke="currentColor"
                strokeWidth="1.4"
                strokeLinecap="round"
                strokeLinejoin="round"
              />
            </svg>
            Refresh
          </button>
        </div>

        {error ? (
          <div className="inline-error" role="alert">
            <span aria-hidden="true">!</span>
            {error}
          </div>
        ) : null}

        {loading && scans.length === 0 ? (
          <div className="scan-list" aria-busy="true">
            {[0, 1, 2].map((index) => (
              <div className="scan-row scan-row-skeleton" key={index}>
                <span className="skeleton skeleton-circle" />
                <span className="skeleton skeleton-line" />
                <span className="skeleton skeleton-short" />
              </div>
            ))}
          </div>
        ) : scans.length === 0 ? (
          <div className="empty-state">
            <span className="empty-icon" aria-hidden="true">
              <svg viewBox="0 0 24 24" width="26" height="26">
                <path
                  d="M12 3 20 5.6v6.2c0 4.9-3.2 8.9-8 10.5-4.8-1.6-8-5.6-8-10.5V5.6L12 3Z"
                  fill="none"
                  stroke="currentColor"
                  strokeWidth="1.3"
                />
                <path d="M9 12h6M12 9v6" fill="none" stroke="currentColor" strokeWidth="1.3" strokeLinecap="round" />
              </svg>
            </span>
            <h3>No audits yet</h3>
            <p>Run your first scan above. OWASP NodeGoat is a good end-to-end test target.</p>
          </div>
        ) : (
          <div className="scan-list">
            {scans.map((scan) => (
              <button
                type="button"
                key={scan.id}
                className="scan-row"
                onClick={() => onNavigate(`/scan/${scan.id}`)}
              >
                <span className="scan-row-main">
                  <span className="scan-repo">{shortRepoName(scan.source)}</span>
                  <span className="scan-sub">
                    {formatDate(scan.createdAt)}
                    <span className="dot-sep" aria-hidden="true">·</span>
                    {scan.source?.type === 'zip' ? 'ZIP upload' : 'GitHub'}
                  </span>
                </span>
                <span className="scan-row-stats">
                  <span className="scan-stat">
                    <strong>{scan.stats?.confirmed ?? 0}</strong>
                    <small>confirmed</small>
                  </span>
                  <span className="scan-stat scan-stat-muted">
                    <strong>{scan.stats?.rejected ?? 0}</strong>
                    <small>rejected</small>
                  </span>
                </span>
                <span className="scan-row-state">
                  <span className="grade-slot">
                    {scan.grade ? (
                      <span className={`grade-badge grade-${gradeTone(scan.grade)}`} title={`Risk grade ${scan.grade}`}>
                        {scan.grade}
                      </span>
                    ) : null}
                  </span>
                  <StatusPill status={scan.status} label={statusLabel(scan.status)} dot />
                </span>
                <span className="scan-row-arrow" aria-hidden="true">
                  <svg viewBox="0 0 16 16" width="14" height="14" aria-hidden="true">
                    <path d="M6 3.5 10.5 8 6 12.5" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" />
                  </svg>
                </span>
              </button>
            ))}
          </div>
        )}
      </section>

      <section className="pipeline-strip" aria-labelledby="pipeline-title">
        <h2 className="pipeline-heading" id="pipeline-title">How it works</h2>
        <ol className="pipeline-list">
          {PIPELINE_STEPS.map((step) => (
            <li key={step.index} className="pipeline-step">
              <span className="pipeline-index">{step.index}</span>
              <h3>{step.title}</h3>
              <p>{step.desc}</p>
            </li>
          ))}
        </ol>
      </section>

      <section className="compare-panel" aria-label="Compare scans">
        <div className="panel-head">
          <div>
            <h2 id="compare-title">Compare scans</h2>
            <p>Select two audits to compare findings and risk scores.</p>
          </div>
        </div>
        <div className="compare-selectors">
          <div className="compare-select">
            <label htmlFor="compare-from">From</label>
            <select
              id="compare-from"
              value={compareFrom}
              onChange={(event) => setCompareFrom(event.target.value)}
              disabled={scans.length === 0}
            >
              <option value="">Select previous scan</option>
              {scans.map((scan) => (
                <option key={scan.id} value={scan.id}>
                  {shortRepoName(scan.source)} · {formatDate(scan.createdAt)} · {scan.status}
                </option>
              ))}
            </select>
          </div>
          <span className="compare-arrow" aria-hidden="true">→</span>
          <div className="compare-select">
            <label htmlFor="compare-to">To</label>
            <select
              id="compare-to"
              value={compareTo}
              onChange={(event) => setCompareTo(event.target.value)}
              disabled={scans.length === 0}
            >
              <option value="">Select current scan</option>
              {scans.map((scan) => (
                <option key={scan.id} value={scan.id}>
                  {shortRepoName(scan.source)} · {formatDate(scan.createdAt)} · {scan.status}
                </option>
              ))}
            </select>
          </div>
          {compareFrom && compareTo && compareFrom !== compareTo ? (
            <button
              type="button"
              className="btn btn-primary"
              onClick={() => onNavigate(`/compare?from=${compareFrom}&to=${compareTo}`)}
            >
              Compare
              <svg viewBox="0 0 16 16" width="14" height="14" aria-hidden="true">
                <path d="M11.25 4L4.75 10.5l6.5 6.5" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" />
              </svg>
            </button>
          ) : null}
        </div>
      </section>
    </div>
  );
}
