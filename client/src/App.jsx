import { useCallback, useEffect, useState } from 'react';
import { api } from './api.js';
import Dashboard from './components/Dashboard.jsx';
import Header from './components/Header.jsx';
import ScanView from './components/ScanView.jsx';
import ComparisonView from './components/ComparisonView.jsx';

function parseRoute() {
  const scanMatch = window.location.pathname.match(/^\/scan\/([^/]+)\/?$/);
  if (scanMatch) return { name: 'scan', id: decodeURIComponent(scanMatch[1]) };
  const compareMatch = window.location.pathname.match(/^\/compare\/?$/);
  if (compareMatch) {
    const params = new URLSearchParams(window.location.search);
    const from = params.get('from');
    const to = params.get('to');
    if (from && to) return { name: 'compare', from, to };
  }
  return { name: 'dashboard' };
}

export default function App() {
  const [route, setRoute] = useState(parseRoute);
  const [health, setHealth] = useState(null);
  const [theme, setTheme] = useState(() => {
    if (typeof document !== 'undefined') {
      const stored = localStorage.getItem('walnut-theme');
      if (stored) return stored;
      return window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
    }
    return 'light';
  });

  useEffect(() => {
    document.documentElement.setAttribute('data-theme', theme);
    localStorage.setItem('walnut-theme', theme);
  }, [theme]);

  const navigate = useCallback((path) => {
    if (window.location.pathname !== path) {
      window.history.pushState({}, '', path);
    }
    setRoute(parseRoute());
    window.scrollTo({ top: 0, behavior: 'smooth' });
  }, []);

  useEffect(() => {
    const onPopState = () => {
      setRoute(parseRoute());
      window.scrollTo({ top: 0 });
    };
    window.addEventListener('popstate', onPopState);
    return () => window.removeEventListener('popstate', onPopState);
  }, []);

  const loadHealth = useCallback(async () => {
    try {
      setHealth(await api('/api/health'));
    } catch {
      setHealth({ ok: false });
    }
  }, []);

  useEffect(() => {
    loadHealth();
    const timer = setInterval(loadHealth, 45_000);
    return () => clearInterval(timer);
  }, [loadHealth]);

  useEffect(() => {
    document.title = route.name === 'scan' ? 'Security audit · Walnut' : 'Walnut — AI Security Auditor';
  }, [route]);

  return (
    <div className="app">
      <div className="app-inner">
        <Header
          health={health}
          onHome={() => navigate('/')}
          theme={theme}
          onToggleTheme={() => setTheme((current) => (current === 'dark' ? 'light' : 'dark'))}
        />
        <main className="main">
          {route.name === 'scan' ? (
            <ScanView key={route.id} scanId={route.id} onBack={() => navigate('/')} />
          ) : route.name === 'compare' ? (
            <ComparisonView
              key={`${route.from}-${route.to}`}
              fromId={route.from}
              toId={route.to}
              onBack={() => navigate('/')}
            />
          ) : (
            <Dashboard health={health} onNavigate={navigate} />
          )}
        </main>
        <footer className="footer">
          <span>Walnut · AI Security Auditor</span>
          <span>Static analysis only — findings are evidence-backed candidates for human review.</span>
          <span className="footer-mono">{typeof window !== 'undefined' ? window.location.host : 'localhost:4317'}</span>
        </footer>
      </div>
    </div>
  );
}
