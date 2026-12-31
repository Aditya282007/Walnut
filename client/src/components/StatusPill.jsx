import { statusLabel } from '../api.js';

export default function StatusPill({ status, label, tone, dot = false }) {
  const resolvedTone = tone ?? status ?? 'neutral';
  const sevMap = {
    critical: 'sev-critical',
    high: 'sev-high',
    medium: 'sev-medium',
    low: 'sev-low',
    info: 'sev-info',
  };
  const statusMap = {
    confirmed: 'status-confirmed',
    rejected: 'status-rejected',
    candidate: 'status-candidate',
  };
  const cls = `pill ${sevMap[resolvedTone] ?? statusMap[resolvedTone] ?? ''}`.trim();
  return (
    <span className={cls}>
      {dot ? <span className="pill-dot" aria-hidden="true" /> : null}
      {label ?? statusLabel(status)}
    </span>
  );
}
