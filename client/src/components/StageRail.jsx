import { phaseLabel, statusLabel } from '../api.js';

const PHASES = [
  { key: 'ingest', caption: 'Fetch & isolate' },
  { key: 'recon', caption: 'Map attack surface' },
  { key: 'detect', caption: 'Scanners' },
  { key: 'agents', caption: 'Specialist review' },
  { key: 'verify', caption: 'Trace & confirm' },
  { key: 'report', caption: 'Verified report' },
];

const ICONS = {
  done: '✓',
  running: '',
  error: '✕',
  canceled: '–',
  pending: '',
};

export default function StageRail({ stages = {}, status, compact = false }) {
  return (
    <ol className={`stage-rail ${compact ? 'stage-rail-compact' : ''}`} aria-label="Audit stages">
      {PHASES.map((phase, index) => {
        const state = stages?.[phase.key] ?? 'pending';
        const active = state === 'running';
        return (
          <li key={phase.key} className={`stage stage-${state}`}>
            <span className={`stage-marker ${active ? 'stage-marker-active' : ''}`} aria-hidden="true">
              {state === 'running' ? <span className="spinner" /> : ICONS[state] || <span className="stage-num">{index + 1}</span>}
            </span>
            <span className="stage-copy">
              <strong>{phaseLabel(phase.key)}</strong>
              {!compact ? <span>{active ? 'In progress…' : statusLabel(state)}</span> : null}
            </span>
            {!compact && index < PHASES.length - 1 ? <span className="stage-line" aria-hidden="true" /> : null}
          </li>
        );
      })}
      {status === 'failed' ? <li className="stage-failed-note">Pipeline stopped early</li> : null}
    </ol>
  );
}
