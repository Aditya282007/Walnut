import { useEffect, useState } from 'react';
import {
  confidencePercent,
  formatLocation,
  findingTitle,
  sourceLabel,
} from '../api.js';
import StatusPill from './StatusPill.jsx';

export default function FindingDetail({ finding, onClose }) {
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    const onKeyDown = (event) => {
      if (event.key === 'Escape') onClose();
    };
    document.addEventListener('keydown', onKeyDown);
    return () => document.removeEventListener('keydown', onKeyDown);
  }, [onClose]);

  if (!finding) return null;

  const copyEvidence = async () => {
    try {
      await navigator.clipboard.writeText(finding.evidence ?? '');
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      setCopied(false);
    }
  };

  const fixIsDiff = /^---\s/m.test(finding.fix ?? '') && /^\+\+\+\s/m.test(finding.fix ?? '');

  return (
    <section className="finding-detail-card" role="dialog" aria-modal="true" aria-labelledby="finding-detail-title">
      <div className="detail-header">
        <div className="detail-badges">
          <StatusPill status={finding.severity} label={finding.severity} />
          <StatusPill status={finding.status} label={finding.status} />
        </div>
        <h3 id="finding-detail-title">{findingTitle(finding)}</h3>
        <code className="detail-location">{formatLocation(finding)}</code>
        <button type="button" className="icon-button detail-close" aria-label="Close finding detail" onClick={onClose}>
          ×
        </button>
      </div>

      <dl className="detail-meta">
        <div>
          <dt>Confidence</dt>
          <dd>
            <span className="confidence-track" aria-hidden="true">
              <span className="confidence-fill" style={{ width: `${confidencePercent(finding.confidence)}%` }} />
            </span>
            {confidencePercent(finding.confidence)}%
          </dd>
        </div>
        <div>
          <dt>Source</dt>
          <dd>{sourceLabel(finding.source)}</dd>
        </div>
        <div>
          <dt>CWE</dt>
          <dd>{finding.cwe ?? '—'}</dd>
        </div>
        <div>
          <dt>OWASP</dt>
          <dd>{finding.owasp ?? '—'}</dd>
        </div>
      </dl>

      {finding.evidence ? (
        <div className="expanded-section">
          <h4>Evidence</h4>
          <div className="evidence-block">
            <pre tabIndex={0}>{finding.evidence}</pre>
            <button type="button" className="copy-button" onClick={copyEvidence}>
              {copied ? 'Copied' : 'Copy'}
            </button>
          </div>
        </div>
      ) : null}

      {finding.explanation ? (
        <div className="expanded-section">
          <h4>Why it matters</h4>
          <p>{finding.explanation}</p>
        </div>
      ) : null}

      {finding.exploitScenario ? (
        <div className="expanded-section">
          <h4>Exploit scenario</h4>
          <p>{finding.exploitScenario}</p>
        </div>
      ) : null}

      {finding.verification?.reason ? (
        <div className="expanded-section">
          <h4>Verification</h4>
          <div className="verification-note">{finding.verification.reason}</div>
          <div className="verification-meta">
            {finding.verification?.by ? <span>checked by {finding.verification.by}</span> : null}
            {finding.verification?.taint ? <span>{finding.verification.taint}</span> : null}
          </div>
        </div>
      ) : null}

      {finding.verification?.trace && (
        <div className="expanded-section">
          <h4>Verification trace</h4>
          <TraceFlow trace={finding.verification.trace} />
        </div>
      ) : null}

      {finding.fix ? (
        <div className="expanded-section">
          <h4>Recommended fix</h4>
          {fixIsDiff ? (
            <pre className="fix-block">{finding.fix}</pre>
          ) : (
            <p>{finding.fix}</p>
          )}
        </div>
      ) : null}

      <button type="button" className="btn btn-sm detail-close-btn" onClick={onClose}>
        Close
      </button>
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
