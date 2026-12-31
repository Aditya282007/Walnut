import { useEffect, useMemo, useRef } from 'react';
import { formatTime, phaseLabel, statusLabel } from '../api.js';

const PHASES = ['ingest', 'recon', 'detect', 'agents', 'verify', 'report'];

const ICONS = {
  done: '✓',
  error: '✕',
  warning: '!',
  started: '▸',
  progress: '·',
  canceled: '–',
};

function EntryIcon({ status }) {
  if (status === 'started' || status === 'progress') return <span className="spinner" aria-hidden="true" />;
  return <span aria-hidden="true">{ICONS[status] ?? '·'}</span>;
}

export default function Timeline({ progress = [], live = false }) {
  const scrollRef = useRef(null);
  const pinnedRef = useRef(true);

  const groups = useMemo(
    () =>
      PHASES.map((phase) => ({
        phase,
        entries: progress.filter((entry) => entry.phase === phase),
      })).filter((group) => group.entries.length > 0),
    [progress],
  );

  useEffect(() => {
    const node = scrollRef.current;
    if (!node || !pinnedRef.current) return;
    node.scrollTop = node.scrollHeight;
  }, [progress.length]);

  const onScroll = () => {
    const node = scrollRef.current;
    if (!node) return;
    pinnedRef.current = node.scrollHeight - node.scrollTop - node.clientHeight < 48;
  };

  return (
    <section className="timeline-panel" aria-label="Agent timeline">
      <div className="panel-head">
        <div>
          <h2>Agent timeline</h2>
          <p>Every stage is streamed live from the audit pipeline.</p>
        </div>
        {live ? (
          <span className="live-tag">
            <span className="live-dot" aria-hidden="true" />
            Live
          </span>
        ) : null}
      </div>

      {groups.length === 0 ? (
        <div className="timeline-empty">
          <span className="spinner spinner-lg" aria-hidden="true" />
          <p>Waiting for the pipeline to report progress…</p>
        </div>
      ) : (
        <div className="timeline" ref={scrollRef} onScroll={onScroll}>
          {groups.map((group) => (
            <div className="timeline-group" key={group.phase}>
              <div className="timeline-phase">
                <span>{phaseLabel(group.phase)}</span>
                <span className="timeline-phase-count">{group.entries.length}</span>
              </div>
              <ol className="timeline-list">
                {group.entries.map((entry) => (
                  <li
                    key={entry.seq ?? `${group.phase}-${entry.ts}-${entry.message}`}
                    className={`timeline-entry entry-${entry.status ?? 'progress'}`}
                  >
                    <span className="timeline-icon" aria-hidden="true">
                      <EntryIcon status={entry.status} />
                    </span>
                    <div className="timeline-body">
                      <div className="timeline-line">
                        {entry.agent ? <strong>{entry.agent}</strong> : <strong>{phaseLabel(group.phase)}</strong>}
                        {entry.counts !== null && entry.counts !== undefined ? (
                          <span className="timeline-count">{entry.counts}</span>
                        ) : null}
                        <time dateTime={entry.ts}>{formatTime(entry.ts)}</time>
                      </div>
                      <p>{entry.message}</p>
                      {entry.status === 'error' || entry.status === 'warning' ? (
                        <span className="timeline-status">{statusLabel(entry.status)}</span>
                      ) : null}
                    </div>
                  </li>
                ))}
              </ol>
            </div>
          ))}
        </div>
      )}
    </section>
  );
}
