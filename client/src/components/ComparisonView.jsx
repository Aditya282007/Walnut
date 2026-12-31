import { useCallback, useEffect, useState } from 'react';
import { api, compareScans, confidencePercent, formatDate, findingTitle, formatLocation, severityRank, sourceLabel } from '../api.js';
import StatusPill from './StatusPill.jsx';

export default function ComparisonView({ fromId, toId, onBack }) {
  const [comparison, setComparison] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);

  useEffect(() => {
    if (!fromId || !toId) {
      setError('Both scan IDs are required');
      setLoading(false);
      return;
    }
    let active = true;
    setLoading(true);
    compareScans(fromId, toId)
      .then((data) => {
        if (!active) return;
        setComparison(data);
      })
      .catch((requestError) => {
        if (!active) return;
        setError(requestError.message);
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [fromId, toId]);

  const renderFindingList = (findings, emptyText) => {
    if (!findings || findings.length === 0) {
      return (
        <div className="scan-list">
          <div className="empty-state">
            <span className="empty-icon" aria-hidden="true">
              <svg viewBox="0 0 24 24" width="24" height="24">
                <path d="M12 2L1 21h22L12 2Z" fill="none" stroke="currentColor" strokeWidth="1.3" strokeLinecap="round" strokeLinejoin="round" />
              </svg>
            </span>
            <h3>{emptyText}</h3>
          </div>
        </div>
      );
    }
    return (
      <ul className="findings-list">
        {findings.map((finding) => (
          <li key={finding.id} className="finding-row row-confirmed">
            <div className="finding-row-header">
              <span className={`severity-marker marker sev-${finding.severity}`} aria-hidden="true" />
              <div className="finding-title-block">
                <span className="finding-title">{findingTitle({ ...finding, title: finding.title })}</span>
                <div className="finding-meta">
                  <span>{finding.cwe ?? 'Unmapped'}</span>
                  {finding.owasp ? <span>· {finding.owasp}</span> : null}
                  <span>{formatLocation(finding)}</span>
                  <span className="muted">{sourceLabel(finding.source)}</span>
                </div>
              </div>
              <StatusPill status={finding.severity} tone={finding.severity} />
            </div>
          </li>
        ))}
      </ul>
    );
  };

  if (loading && !comparison) {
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
          <p>Loading comparison…</p>
        </div>
      </div>
    );
  }

  if (error || !comparison) {
    return (
      <div className="scan-view">
        <button type="button" className="back-link" onClick={onBack}>
          <svg viewBox="0 0 16 16" width="14" height="14" aria-hidden="true">
            <path d="M11.25 4L4.75 10.5l6.5 6.5" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" />
          </svg>
          <span>All audits</span>
        </button>
        <div className="panel empty-state">
          <h2>Comparison failed</h2>
          <p>{error ?? 'Unable to load comparison data.'}</p>
          <button type="button" className="btn" onClick={onBack}>
            Back to dashboard
          </button>
        </div>
      </div>
    );
  }

  const { from, to, summary } = comparison;
  const scoreDelta = summary.scoreDelta;
  const deltaText = scoreDelta > 0 ? `+${scoreDelta}` : scoreDelta < 0 ? `${scoreDelta}` : '0';
  const deltaTone = scoreDelta < 0 ? 'sev-critical' : scoreDelta > 0 ? 'sev-high' : 'sev-medium';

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
            Scan comparison
          </span>
          <h1>{from.source?.url ?? from.source?.name ?? 'Previous scan'} → {to.source?.url ?? to.source?.name ?? 'Current scan'}</h1>
          <div className="scan-meta-row">
            <span>{formatDate(from.createdAt)}</span>
            <span className="dot-sep" aria-hidden="true">→</span>
            <span>{formatDate(to.createdAt)}</span>
          </div>
        </div>
      </section>

      <section className="panel" aria-label="Comparison summary">
        <div className="panel-head">
          <div>
            <h2>Score change</h2>
            <p>Risk score moved from {from.score} to {to.score}.</p>
          </div>
        </div>
        <div className="verdict-stats">
          <div className="stat-item">
            <span className="stat-value">{from.score}</span>
            <span className="stat-label">Previous score</span>
          </div>
          <div className="stat-item">
            <span className="stat-value">{to.score}</span>
            <span className="stat-label">Current score</span>
          </div>
          <div className="stat-item">
            <span className={`stat-value ${deltaTone}`}>{deltaText}</span>
            <span className="stat-label">Score delta</span>
          </div>
          <div className="stat-item">
            <span className="stat-value">{summary.new}</span>
            <span className="stat-label">New findings</span>
          </div>
          <div className="stat-item">
            <span className="stat-value">{summary.fixed}</span>
            <span className="stat-label">Fixed findings</span>
          </div>
          <div className="stat-item">
            <span className="stat-value">{summary.unchanged}</span>
            <span className="stat-label">Unchanged</span>
          </div>
        </div>
      </section>

      <section className="findings-panel" aria-label="New findings">
        <div className="findings-head">
          <div>
            <h2>New findings ({summary.new})</h2>
            <p>Findings present in the current scan but not in the previous scan.</p>
          </div>
        </div>
        {renderFindingList(comparison.new, 'No new findings.')}
      </section>

      <section className="findings-panel" aria-label="Fixed findings">
        <div className="findings-head">
          <div>
            <h2>Fixed findings ({summary.fixed})</h2>
            <p>Findings present in the previous scan but resolved in the current scan.</p>
          </div>
        </div>
        {renderFindingList(comparison.fixed, 'No findings were fixed.')}
      </section>

      <section className="findings-panel" aria-label="Unchanged findings">
        <div className="findings-head">
          <div>
            <h2>Unchanged findings ({summary.unchanged})</h2>
            <p>Findings present in both scans.</p>
          </div>
        </div>
        {renderFindingList(comparison.unchanged, 'No unchanged findings.')}
      </section>
    </div>
  );
}
