import { useEffect, useState } from 'react';
import ReactMarkdown from 'react-markdown';
import remarkGfm from 'remark-gfm';
import { api } from '../api.js';

export default function ReportView({ scanId, ready, status }) {
  const [markdown, setMarkdown] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(null);

  useEffect(() => {
    if (!ready) {
      setMarkdown('');
      setError(null);
      return undefined;
    }
    let active = true;
    setLoading(true);
    setError(null);
    api(`/api/scans/${scanId}/report`)
      .then((data) => {
        if (!active) return;
        setMarkdown(typeof data.markdown === 'string' ? data.markdown : '');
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
  }, [scanId, ready]);

  if (!ready) {
    const failed = status === 'failed' || status === 'canceled';
    return (
      <section className="report-pending">
        <span className={`report-pending-icon ${failed ? 'report-pending-icon-error' : ''}`} aria-hidden="true">
          {failed ? '!' : <span className="spinner spinner-lg" />}
        </span>
        <h2>{failed ? 'No report was produced' : 'The report is being written'}</h2>
        <p>
          {failed
            ? 'This audit stopped before the reporting stage. Check the timeline for the failure reason.'
            : 'Once the verifier finishes, the reporter assembles the executive summary, graded findings and remediation plan here.'}
        </p>
      </section>
    );
  }

  if (loading) {
    return (
      <section className="report-loading" aria-busy="true">
        <span className="spinner spinner-lg" aria-hidden="true" />
        <span>Loading report…</span>
      </section>
    );
  }

  if (error) {
    return (
      <div className="inline-error" role="alert">
        <span aria-hidden="true">!</span>
        {error}
      </div>
    );
  }

  return (
    <div className="report-viewer">
      <div className="report-toolbar">
        <div>
          <h2>Audit report</h2>
          <p>Markdown generated from confirmed findings only.</p>
        </div>
        <a className="btn btn-sm" href={`/api/scans/${scanId}/report.md`} download>
          <svg viewBox="0 0 16 16" width="13" height="13" aria-hidden="true">
            <path
              d="M8 2.5v7.2m0 0L5 6.8m3 2.9 3-2.9M3 11.5v1.3h10v-1.3"
              fill="none"
              stroke="currentColor"
              strokeWidth="1.4"
              strokeLinecap="round"
              strokeLinejoin="round"
            />
          </svg>
          Download .md
        </a>
      </div>
      <div className="report markdown-body">
        <ReactMarkdown
          remarkPlugins={[remarkGfm]}
          components={{
            a: ({ node, ...props }) => <a {...props} target="_blank" rel="noreferrer noopener" />,
            table: ({ node, ...props }) => (
              <div className="report-table-wrap" tabIndex={0} role="region" aria-label="Report table">
                <table {...props} />
              </div>
            ),
          }}
        >
          {markdown}
        </ReactMarkdown>
      </div>
    </div>
  );
}
