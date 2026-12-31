import { useCallback, useEffect, useRef, useState } from 'react';
import { api } from './api.js';

const TERMINAL = new Set(['completed', 'failed', 'canceled']);

/**
 * Load a scan, its findings, and stream progress over SSE. Falls back to
 * polling when the event stream cannot stay connected.
 */
export function useScan(scanId) {
  const [scan, setScan] = useState(null);
  const [findings, setFindings] = useState([]);
  const [progress, setProgress] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [connection, setConnection] = useState('connecting');
  const sourceRef = useRef(null);
  const closedRef = useRef(false);

  const refresh = useCallback(async () => {
    if (!scanId) return { scan: null, terminal: false };
    try {
      const [nextScan, nextFindings] = await Promise.all([
        api(`/api/scans/${scanId}`),
        api(`/api/scans/${scanId}/findings`),
      ]);
      setScan(nextScan);
      setFindings(Array.isArray(nextFindings.findings) ? nextFindings.findings : []);
      if (Array.isArray(nextScan.progress) && nextScan.progress.length > 0) {
        setProgress((previous) => {
          const bySeq = new Map(previous.map((entry) => [entry.seq, entry]));
          for (const entry of nextScan.progress) bySeq.set(entry.seq, entry);
          return [...bySeq.values()].sort((a, b) => (a.seq ?? 0) - (b.seq ?? 0));
        });
      }
      const terminal = TERMINAL.has(nextScan.status);
      if (terminal) closedRef.current = true;
      return { scan: nextScan, terminal };
    } catch (requestError) {
      setError(requestError.message);
      return { scan: null, terminal: false };
    }
  }, [scanId]);

  useEffect(() => {
    closedRef.current = false;
    let disposed = false;
    let pollTimer = null;
    let refreshTimer = null;
    setLoading(true);
    setError(null);
    setConnection('connecting');

    const addProgress = (entry) => {
      if (!entry || typeof entry !== 'object') return;
      setProgress((previous) => {
        if (previous.some((item) => item.seq === entry.seq)) return previous;
        return [...previous, entry].sort((a, b) => (a.seq ?? 0) - (b.seq ?? 0));
      });
      if (entry.phase && entry.status === 'done' && typeof entry.counts === 'number') {
        setScan((previous) => {
          if (!previous) return previous;
          const stats = { ...(previous.stats ?? {}) };
          if (entry.phase === 'agents') stats.candidates = entry.counts;
          if (entry.phase === 'verify') stats.confirmed = entry.counts;
          return {
            ...previous,
            stats,
            status: previous.status === 'queued' ? 'running' : previous.status,
          };
        });
      }
      if (entry.phase && ['agents', 'verify'].includes(entry.phase) && entry.status === 'done') {
        clearTimeout(refreshTimer);
        refreshTimer = setTimeout(() => {
          if (!disposed) refresh();
        }, 300);
      }
    };

    const applyScanPatch = (patch) => {
      if (!patch || typeof patch !== 'object') return;
      setScan((previous) => {
        if (!previous) return previous;
        return {
          ...previous,
          ...patch,
          stats: patch.stats ? { ...(previous.stats ?? {}), ...patch.stats } : previous.stats,
        };
      });
    };

    const bootstrap = async () => {
      const result = await refresh();
      if (disposed) return;
      setLoading(false);
      if (result.terminal) {
        setConnection('closed');
        return;
      }

      const source = new EventSource(`/api/scans/${scanId}/events`);

      source.addEventListener('open', () => {
        if (!closedRef.current) setConnection('live');
      });

      source.addEventListener('snapshot', (event) => {
        try {
          applyScanPatch(JSON.parse(event.data));
        } catch {
          /* ignore malformed snapshot */
        }
      });

      source.addEventListener('progress', (event) => {
        try {
          addProgress(JSON.parse(event.data));
        } catch {
          /* ignore malformed progress */
        }
      });

      source.addEventListener('complete', (event) => {
        try {
          const data = JSON.parse(event.data);
          if (data?.scan) applyScanPatch(data.scan);
        } catch {
          /* terminal payload is best-effort */
        }
        closedRef.current = true;
        setConnection('closed');
        source.close();
        clearInterval(pollTimer);
        pollTimer = null;
        refresh();
      });

      source.addEventListener('canceled', (event) => {
        let message = 'Scan cancelled';
        try {
          const data = JSON.parse(event.data);
          if (data?.error) message = data.error;
        } catch {
          /* ignore malformed terminal payload */
        }
        closedRef.current = true;
        setConnection('closed');
        setError(message);
        source.close();
        clearInterval(pollTimer);
        pollTimer = null;
        refresh();
      });

      source.addEventListener('error', (event) => {
        if (event?.data) {
          let message = 'Scan failed';
          try {
            const data = JSON.parse(event.data);
            if (data?.error) message = data.error;
          } catch {
            /* ignore malformed terminal payload */
          }
          closedRef.current = true;
          setConnection('closed');
          setError(message);
          source.close();
          refresh();
          return;
        }
        if (closedRef.current) return;
        setConnection('reconnecting');
        if (!pollTimer) {
          pollTimer = setInterval(async () => {
            const result = await refresh();
            if (result.terminal) {
              clearInterval(pollTimer);
              pollTimer = null;
              setConnection('closed');
              source.close();
            }
          }, 4000);
        }
      });

      sourceRef.current = source;
    };

    bootstrap();

    return () => {
      disposed = true;
      closedRef.current = true;
      clearTimeout(refreshTimer);
      clearInterval(pollTimer);
      sourceRef.current?.close();
      sourceRef.current = null;
    };
  }, [scanId, refresh]);

  return { scan, findings, progress, loading, error, connection, refresh };
}
