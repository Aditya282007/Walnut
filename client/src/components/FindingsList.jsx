import { useMemo, useState } from 'react';
import {
  SEVERITY_ORDER,
  confidencePercent,
  findingTitle,
  formatLocation,
  severityRank,
  sourceLabel,
} from '../api.js';
import StatusPill from './StatusPill.jsx';

const STATUS_FILTERS = ['all', 'confirmed', 'rejected', 'candidate'];

export default function FindingsList({ findings = [], loading = false }) {
  const [severity, setSeverity] = useState('all');
  const [status, setStatus] = useState('all');
  const [query, setQuery] = useState('');
  const [expandedId, setExpandedId] = useState(null);

  const severityCounts = useMemo(() => {
    const counts = Object.fromEntries(SEVERITY_ORDER.map((value) => [value, 0]));
    for (const finding of findings) counts[finding.severity] = (counts[finding.severity] ?? 0) + 1;
    return counts;
  }, [findings]);

  const statusCounts = useMemo(() => {
    const counts = { all: findings.length, confirmed: 0, rejected: 0, candidate: 0 };
    for (const finding of findings) counts[finding.status] = (counts[finding.status] ?? 0) + 1;
    return counts;
  }, [findings]);

  const noisy = statusCounts.rejected;

  const filtered = useMemo(() => {
    const needle = query.trim().toLowerCase();
    return findings
      .filter((finding) => severity === 'all' || finding.severity === severity)
      .filter((finding) => status === 'all' || finding.status === status)
      .filter((finding) => {
        if (!needle) return true;
        return [finding.title, finding.file, finding.cwe, finding.owasp, finding.explanation, finding.source]
          .filter(Boolean)
          .some((value) => String(value).toLowerCase().includes(needle));
      })
      .sort((a, b) => severityRank(a.severity) - severityRank(b.severity) || b.confidence - a.confidence);
  }, [findings, severity, status, query]);

  const clearFilters = () => {
    setSeverity('all');
    setStatus('all');
    setQuery('');
  };

  return (
    <section className="findings-panel" aria-label="Findings">
      <div className="findings-head">
        <div>
          <h2>Findings</h2>
          <p>
            {findings.length === 0
              ? 'Candidates appear here as soon as the agents finish.'
              : `${statusCounts.confirmed} confirmed · ${noisy} rejected as false positives or unproven`}
          </p>
        </div>
        <div className="findings-search">
          <svg viewBox="0 0 16 16" width="14" height="14" aria-hidden="true">
            <circle cx="7" cy="7" r="4.3" fill="none" stroke="currentColor" strokeWidth="1.4" />
            <path d="m10.3 10.3 3 3" fill="none" stroke="currentColor" strokeWidth="1.4" strokeLinecap="round" />
          </svg>
          <input
            type="search"
            value={query}
            onChange={(event) => setQuery(event.target.value)}
            placeholder="Search file, CWE, title…"
            aria-label="Search findings"
          />
        </div>
      </div>

      <div className="filter-bar">
        <div className="filter-group" role="group" aria-label="Filter by severity">
          <button
            type="button"
            className={`filter-chip ${severity === 'all' ? 'filter-chip-active' : ''}`}
            aria-pressed={severity === 'all'}
            onClick={() => setSeverity('all')}
          >
            All severities <span>{findings.length}</span>
          </button>
          {SEVERITY_ORDER.filter((value) => severityCounts[value] > 0).map((value) => (
            <button
              type="button"
              key={value}
              className={`filter-chip sev-chip sev-chip-${value} ${severity === value ? 'filter-chip-active' : ''}`}
              aria-pressed={severity === value}
              onClick={() => setSeverity(value)}
            >
              {value} <span>{severityCounts[value]}</span>
            </button>
          ))}
        </div>
        <div className="filter-group filter-group-status" role="group" aria-label="Filter by verification status">
          {STATUS_FILTERS.map((value) => (
            <button
              type="button"
              key={value}
              className={`filter-chip ${status === value ? 'filter-chip-active' : ''}`}
              aria-pressed={status === value}
              onClick={() => setStatus(value)}
            >
              {value === 'all' ? 'All statuses' : value} <span>{statusCounts[value] ?? 0}</span>
            </button>
          ))}
        </div>
      </div>

      {findings.length === 0 ? (
        <div className="findings-empty">
          {loading ? (
            <>
              <span className="spinner spinner-lg" aria-hidden="true" />
              <p>Loading findings…</p>
            </>
          ) : (
            <>
              <span className="empty-icon" aria-hidden="true">
                <svg viewBox="0 0 24 24" width="24" height="24">
                  <path d="m5 12 4.5 4.5L19 7" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" />
                </svg>
              </span>
              <h3>No findings yet</h3>
              <p>The agents are still working, or no candidates were generated for this repository.</p>
            </>
          )}
        </div>
      ) : filtered.length === 0 ? (
        <div className="findings-empty">
          <h3>No matches</h3>
          <p>No findings match the current filters.</p>
          <button type="button" className="btn btn-sm" onClick={clearFilters}>
            Clear filters
          </button>
        </div>
      ) : (
        <>
          <ul className="findings-list">
            {filtered.map((finding) => {
              const isExpanded = expandedId === finding.id;
              const isConfirmed = finding.status === 'confirmed';
              const sevClass = `sev-${finding.severity}`;
              return (
                <li
                  key={finding.id}
                  className={`finding-row ${isExpanded ? 'expanded' : ''} row-${finding.status}`}
                  onClick={() => setExpandedId(isExpanded ? null : finding.id)}
                  role="button"
                  tabIndex={0}
                  aria-label={`Open ${findingTitle(finding)}`}
                  onKeyDown={(event) => {
                    if (event.key === 'Enter' || event.key === ' ') {
                      event.preventDefault();
                      setExpandedId(isExpanded ? null : finding.id);
                    }
                  }}
                >
                  <div className="finding-row-header">
                    <span className={`severity-marker marker ${sevClass}`} aria-hidden="true" />
                    <div className="finding-title-block">
                      <span className="finding-title">{findingTitle(finding)}</span>
                      <div className="finding-meta">
                        <span>{finding.cwe ?? 'Unmapped'}</span>
                        {finding.owasp ? <span>· {finding.owasp}</span> : null}
                        <span>{formatLocation(finding)}</span>
                        <span className="muted">{sourceLabel(finding.source)}</span>
                      </div>
                    </div>
                    <span className="finding-status-badge">
                      {isConfirmed ? 'confirmed' : finding.status === 'rejected' ? 'rejected' : 'candidate'}
                    </span>
                    <button
                      type="button"
                      className="expand-toggle"
                      aria-label={isExpanded ? 'Collapse details' : 'Expand details'}
                      aria-expanded={isExpanded}
                      onClick={(event) => {
                        event.stopPropagation();
                        setExpandedId(isExpanded ? null : finding.id);
                      }}
                    >
                      <svg viewBox="0 0 16 16" width="14" height="14" aria-hidden="true">
                        <path
                          d="M4 6.25 8 10.25l4-4"
                          fill="none"
                          stroke="currentColor"
                          strokeWidth="1.6"
                          strokeLinecap="round"
                          strokeLinejoin="round"
                        />
                      </svg>
                    </button>
                  </div>
                  {isExpanded && (
                    <div className="finding-expanded">
                      <div className="expanded-section">
                        <h4>Evidence</h4>
                        {finding.evidence ? (
                          <div className="evidence-block">
                            <pre tabIndex={0}>{finding.evidence}</pre>
                            <button
                              type="button"
                              className="copy-button"
                              onClick={async () => {
                                try {
                                  await navigator.clipboard.writeText(finding.evidence ?? '');
                                } catch {}
                              }}
                            >
                              Copy
                            </button>
                          </div>
                        ) : (
                          <p className="muted">No code excerpt was captured for this finding.</p>
                        )}
                      </div>
                      <div className="expanded-section">
                        <h4>Why it matters</h4>
                        <p>{finding.explanation || 'No explanation was supplied.'}</p>
                      </div>
                      <div className="expanded-section">
                        <h4>Exploit scenario</h4>
                        <p>{finding.exploitScenario || 'No concrete exploit path was recorded.'}</p>
                      </div>
                      <div className="expanded-section">
                        <h4>Verification</h4>
                        <div className="verification-note">
                          {finding.verification?.reason || 'No verifier note recorded.'}
                        </div>
                        <div className="verification-meta">
                          {finding.verification?.by ? <span>checked by {finding.verification.by}</span> : null}
                          {finding.verification?.taint ? <span>{finding.verification.taint}</span> : null}
                        </div>
                      </div>
                      {finding.verification?.trace && (
                        <div className="expanded-section">
                          <h4>Verification trace</h4>
                          <TraceFlow trace={finding.verification.trace} />
                        </div>
                      )}
                      {finding.fix ? (
                        <div className="expanded-section">
                          <h4>Recommended fix</h4>
                          {/^---\s/m.test(finding.fix) && /^\+\+\+\s/m.test(finding.fix) ? (
                            <pre className="fix-block">{finding.fix}</pre>
                          ) : (
                            <p>{finding.fix}</p>
                          )}
                        </div>
                      ) : null}
                    </div>
                  )}
                </li>
              );
            })}
          </ul>
          <div className="table-foot">
            <span>
              Showing {filtered.length} of {findings.length} findings
            </span>
            {noisy > 0 && status !== 'rejected' ? (
              <button type="button" className="link-button" onClick={() => setStatus('rejected')}>
                Review {noisy} rejected candidate{noisy === 1 ? '' : 's'}
              </button>
            ) : null}
          </div>
        </>
      )}
    </section>
  );
}

function TraceStep({ step, isLast, isFirst }) {
  return (
    <div className="trace-step">
      <div className="trace-dot" aria-hidden="true" />
      <div className="trace-line" aria-hidden="true" />
      <div className="trace-content">
        <div className="trace-kind">{step.kind}</div>
        <div className="trace-location">
          <span>{step.file}</span>
          <span>:{step.line}</span>
        </div>
        {step.expression && (
          <div className="trace-expression">{step.expression}</div>
        )}
      </div>
    </div>
  );
}

function TraceFlow({ trace }) {
  const { source, steps, sink } = trace ?? {};
  const allSteps = [];
  if (source) allSteps.push({ ...source, role: 'source' });
  for (const step of steps) allSteps.push({ ...step, role: 'step' });
  if (sink) allSteps.push({ ...sink, role: 'sink' });

  if (allSteps.length === 0) {
    return (
      <div className="trace-empty">
        <p className="muted">No source-to-sink trace was recorded for this finding.</p>
      </div>
    );
  }

  return (
    <div className="trace-flow">
      {allSteps.map((step, index) => {
        const isFirst = index === 0;
        const isLast = index === allSteps.length - 1;
        return (
          <TraceStep key={`${step.file}:${step.line}`} step={step} isFirst={isFirst} isLast={isLast} />
        );
      })}
    </div>
  );
}
