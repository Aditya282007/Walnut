import { useRef, useState } from 'react';
import { api, formatBytes } from '../api.js';

// Accepts all valid GitHub repo URL forms:
//   https://github.com/o/r, https://github.com/o/r/, https://github.com/o/r.git,
//   https://www.github.com/o/r, https://github.com/o/r/tree/branch-name,
//   github.com/o/r (no scheme)
// Rejects http:// and all other schemes, other hosts, IPs, localhost, shell metacharacters.
const GITHUB_URL_INPUT = /^(?:https:\/\/(?:www\.)?github\.com\/|github\.com\/)[a-zA-Z0-9_.-]+\/[a-zA-Z0-9_.-]+(?:\.git)?(?:\/tree\/[a-zA-Z0-9_.-]+)?\/?$/i;

function normalizeGitHubUrl(input) {
  const trimmed = input.trim();
  if (!trimmed || !trimmed.includes('/')) {
    return { url: '', branch: undefined };
  }

  let withoutScheme = trimmed.replace(/^https?:\/\/(?:www\.)?/i, '').replace(/^www\./i, '');
  if (!withoutScheme.startsWith('github.com/')) {
    return { url: '', branch: undefined };
  }

  const path = withoutScheme.slice('github.com/'.length);
  const parts = path.split('/').filter(Boolean);

  const owner = parts[0]?.replace(/\/$/, '') ?? '';
  const repo = parts[1]?.replace(/\.git$/, '').replace(/\/$/, '') ?? '';

  if (!owner || !repo) {
    return { url: '', branch: undefined };
  }

  let branch;
  if (parts.length >= 4 && parts[2] === 'tree') {
    branch = parts[3];
  }

  return { url: `https://github.com/${owner}/${repo}`, branch };
}

export default function SubmitPanel({ health, onStarted }) {
  const [tab, setTab] = useState('url');
  const [url, setUrl] = useState('');
  const [file, setFile] = useState(null);
  const [dragging, setDragging] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);
  const inputRef = useRef(null);
  const dragDepth = useRef(0);

  const maxZipBytes = health?.limits?.maxZipBytes ?? 50 * 1024 * 1024;
  const sampleRepoUrl = health?.sampleRepoUrl ?? 'https://github.com/OWASP/NodeGoat';

  const acceptFile = (candidate) => {
    if (!candidate) return;
    setError(null);
    if (!/\.zip$/i.test(candidate.name)) {
      setError('Only .zip archives are accepted.');
      return;
    }
    if (candidate.size > maxZipBytes) {
      setError(`Archive is ${formatBytes(candidate.size)}. The limit is ${formatBytes(maxZipBytes)}.`);
      return;
    }
    setFile(candidate);
  };

  const onDrop = (event) => {
    event.preventDefault();
    dragDepth.current = 0;
    setDragging(false);
    acceptFile(event.dataTransfer?.files?.[0]);
  };

  const onDragEnter = (event) => {
    event.preventDefault();
    dragDepth.current += 1;
    setDragging(true);
  };

  const onDragLeave = (event) => {
    event.preventDefault();
    dragDepth.current = Math.max(0, dragDepth.current - 1);
    if (dragDepth.current === 0) setDragging(false);
  };

  const submit = async (event) => {
    event.preventDefault();
    if (busy) return;
    setError(null);

    if (tab === 'url') {
      const normalized = normalizeGitHubUrl(url);
      if (!normalized.url) {
        setError('Enter a public GitHub repository URL, for example https://github.com/owner/repo');
        return;
      }
    }

    if (tab === 'zip' && !file) {
      setError('Choose a ZIP archive to audit.');
      return;
    }

    setBusy(true);
    try {
      let response;
      if (tab === 'url') {
        response = await api('/api/scans', {
          method: 'POST',
          body: JSON.stringify({ url: url }),
        });
      } else {
        const form = new FormData();
        form.append('file', file);
        response = await api('/api/scans/upload', { method: 'POST', body: form });
      }
      setFile(null);
      setUrl('');
      onStarted?.(response.id);
    } catch (requestError) {
      setError(requestError.message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <section className="submit-panel" aria-labelledby="submit-title">
      <div className="submit-head">
        <div>
          <h2 id="submit-title">Start a new audit</h2>
          <p>Scanners produce raw signals. Agents reason about the code. The verifier keeps only what it can prove.</p>
        </div>
      </div>

      <div className="tabs" role="tablist" aria-label="Repository source">
        <button
          type="button"
          role="tab"
          aria-selected={tab === 'url'}
          className={`tab ${tab === 'url' ? 'tab-active' : ''}`}
          onClick={() => { setTab('url'); setError(null); }}
        >
          <svg viewBox="0 0 16 16" width="14" height="14" aria-hidden="true">
            <path
              d="M6 10.5 10.5 6M5.2 8.2 3.7 9.7a2.7 2.7 0 0 0 3.8 3.8l1.6-1.6M10.8 7.8l1.5-1.5a2.7 2.7 0 1 0-3.8-3.8L6.9 4.1"
              fill="none"
              stroke="currentColor"
              strokeWidth="1.4"
              strokeLinecap="round"
            />
          </svg>
          GitHub URL
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={tab === 'zip'}
          className={`tab ${tab === 'zip' ? 'tab-active' : ''}`}
          onClick={() => { setTab('zip'); setError(null); }}
        >
          <svg viewBox="0 0 16 16" width="14" height="14" aria-hidden="true">
            <path
              d="M3 2.5h10v11H3v-11Zm5 0v3m0 1.5v2m0 1.5v2"
              fill="none"
              stroke="currentColor"
              strokeWidth="1.4"
              strokeLinejoin="round"
            />
          </svg>
          ZIP upload
        </button>
      </div>

      <form onSubmit={submit} className="submit-form">
        {tab === 'url' ? (
          <div className="field">
            <label htmlFor="repo-url" className="label">Public GitHub repository</label>
            <div className="input-row">
              <input
                id="repo-url"
                name="repo-url"
                type="text"
                inputMode="url"
                autoComplete="off"
                spellCheck="false"
                placeholder="github.com/owner/repository"
                value={url}
                onChange={(event) => setUrl(event.target.value.trim())}
                disabled={busy}
              />
            </div>
            <div className="field-hint">
              <span>Cloned with read-only args into a temp directory and deleted when the scan ends.</span>
              <button
                type="button"
                className="link-button"
                onClick={() => setUrl(sampleRepoUrl)}
                disabled={busy}
              >
                Use OWASP NodeGoat
              </button>
            </div>
            <p className="url-preview" aria-live="polite">
              {url.trim() ? url.trim() : 'https://github.com/owner/repository'}
            </p>
          </div>
        ) : (
          <div className="field">
            <span className="field-label">Repository archive</span>
            <div
              className={`dropzone ${dragging ? 'dropzone-active' : ''} ${file ? 'dropzone-filled' : ''}`}
              onDrop={onDrop}
              onDragOver={(event) => event.preventDefault()}
              onDragEnter={onDragEnter}
              onDragLeave={onDragLeave}
              onClick={() => inputRef.current?.click()}
              onKeyDown={(event) => {
                if (event.key === 'Enter' || event.key === ' ') {
                  event.preventDefault();
                  inputRef.current?.click();
                }
              }}
              role="button"
              tabIndex={0}
              aria-label="Choose or drop a ZIP archive"
            >
              <input
                ref={inputRef}
                type="file"
                accept=".zip,application/zip"
                className="sr-only"
                onChange={(event) => acceptFile(event.target.files?.[0])}
                disabled={busy}
              />
              {file ? (
                <div className="dropzone-file">
                  <span className="file-icon" aria-hidden="true">ZIP</span>
                  <span>
                    <strong>{file.name}</strong>
                    <small>{formatBytes(file.size)} · ready to scan</small>
                  </span>
                  <button
                    type="button"
                    className="icon-button"
                    aria-label="Remove selected file"
                    onClick={(event) => { event.stopPropagation(); setFile(null); }}
                  >
                    ×
                  </button>
                </div>
              ) : (
                <>
                  <span className="dropzone-icon" aria-hidden="true">
                    <svg viewBox="0 0 24 24" width="26" height="26">
                      <path
                        d="M12 16V4m0 0L7.5 8.5M12 4l4.5 4.5M4 15v3.5A1.5 1.5 0 0 0 5.5 20h13a1.5 1.5 0 0 0 1.5-1.5V15"
                        fill="none"
                        stroke="currentColor"
                        strokeWidth="1.5"
                        strokeLinecap="round"
                        strokeLinejoin="round"
                      />
                    </svg>
                  </span>
                  <strong>Drop a ZIP here, or click to browse</strong>
                  <span>Source only. Never installs dependencies or runs repository code.</span>
                  <span className="dropzone-limit">Max {formatBytes(maxZipBytes)} · .zip</span>
                </>
              )}
            </div>
          </div>
        )}

        {error ? (
          <div className="inline-error" role="alert">
            <span aria-hidden="true">!</span>
            {error}
          </div>
        ) : null}

        <div className="submit-actions">
          <button type="submit" className="btn btn-primary btn-lg" disabled={busy}>
            {busy ? (
              <>
                <span className="spinner" aria-hidden="true" /> Starting audit…
              </>
            ) : (
              <>
                Run security audit
                <span aria-hidden="true">→</span>
              </>
            )}
          </button>
          <span className="submit-note">
            <svg viewBox="0 0 16 16" width="13" height="13" aria-hidden="true">
              <path d="M8 1.8 13 3.6v4.2c0 3.3-2.1 5.9-5 6.9-2.9-1-5-3.6-5-6.9V3.6L8 1.8Z" fill="none" stroke="currentColor" strokeWidth="1.3" />
            </svg>
            Read-only static analysis. Your code never leaves this machine.
          </span>
        </div>
      </form>
    </section>
  );
}
