function WalnutMark() {
  return (
    <svg viewBox="0 0 32 32" width="36" height="36" aria-hidden="true" focusable="false">
      <defs>
        <linearGradient id="walnut-grad" x1="0%" y1="0%" x2="100%" y2="100%">
          <stop offset="0%" stopColor="#A97A2F" />
          <stop offset="100%" stopColor="#5E401C" />
        </linearGradient>
      </defs>
      {/* Left half of walnut shell */}
      <path
        d="M16 2 C10 2 6 7 6 13 C6 19 11 23 16 23 C21 23 26 19 26 13 C26 7 22 2 16 2 Z"
        fill="url(#walnut-grad)"
      />
      {/* Crack line */}
      <path
        d="M16 2 Q10 7 10 13 Q10 19 16 19"
        fill="none"
        stroke="#3E2A0B"
        strokeWidth="1.5"
        strokeLinecap="round"
      />
      {/* Right half subtle edge */}
      <path
        d="M16 2 C22 2 26 7 26 13 C26 19 21 23 16 23"
        fill="none"
        stroke="#5E401C"
        strokeWidth="1"
        opacity="0.4"
      />
    </svg>
  );
}

export default function Header({ health, onHome, theme = 'light', onToggleTheme }) {
  const llmReady = Boolean(health?.llm?.modelPresent);
  const scanners = health?.scanners ? Object.values(health.scanners) : [];
  const scannerCount = scanners.filter((scanner) => scanner?.available).length;
  const isDark = theme === 'dark';

  return (
    <header className="topbar">
      <button type="button" className="brand" onClick={onHome} aria-label="Walnut home">
        <span className="walnut-mark">
          <WalnutMark />
        </span>
        <span className="brand-text">
          <strong>Walnut</strong>
          <span>AI Security Auditor</span>
        </span>
      </button>

      <div className="topbar-status" aria-label="Environment status">
        <span
          className={`env-chip ${llmReady ? 'env-ok' : 'env-warn'}`}
          title={health?.llm?.error ?? health?.llm?.model ?? ''}
        >
          <span className="env-dot" aria-hidden="true" />
          {llmReady ? `LLM · ${health.llm.model}` : 'Deterministic mode'}
        </span>
        <span className={`env-chip ${scannerCount > 0 ? 'env-ok' : 'env-warn'}`}>
          <span className="env-dot" aria-hidden="true" />
          {health ? `${scannerCount}/${scanners.length || 3} scanners` : 'Scanners —'}
        </span>
        <button
          type="button"
          className="theme-toggle"
          onClick={onToggleTheme}
          aria-label={isDark ? 'Switch to light theme' : 'Switch to dark theme'}
          title={isDark ? 'Switch to light theme' : 'Switch to dark theme'}
        >
          {isDark ? '☀' : '☽'}
        </button>
        <span className="env-chip env-lock" title="The server refuses to bind to anything except loopback">
          <svg viewBox="0 0 16 16" width="12" height="12" aria-hidden="true">
            <path
              d="M4.5 7V5.3a3.5 3.5 0 1 1 7 0V7M3.5 7h9v6.2h-9V7Z"
              fill="none"
              stroke="currentColor"
              strokeWidth="1.3"
              strokeLinejoin="round"
            />
          </svg>
          localhost only
        </span>
      </div>
    </header>
  );
}
