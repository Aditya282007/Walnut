# AI Security Auditor

Local, evidence-backed security review for Node.js / Express / React codebases. Point it at a public GitHub repository or upload a ZIP; it runs optional scanners, builds a static attack-surface map, asks a team of security agents to propose findings, verifies every candidate against the real code, and produces a Markdown report.

The app is deliberately local-first: no repository code is installed or executed, the server binds to loopback only, and the LLM runs through your own Ollama instance.

## What it does

```
ingest -> recon -> detect (scanners) -> agents -> verify -> report
```

| Stage | What happens |
| --- | --- |
| **Ingest** | Safe `git clone --depth 1` into an isolated temp directory, or guarded ZIP extraction. `node_modules`, binaries, symlinks and oversized files are skipped. |
| **Recon** | Babel AST parsing of Express apps, routers, mounts, middleware chains, auth coverage, handlers and request-input sources. Also fingerprints the stack and dependencies. |
| **Detect** | Optional Semgrep, Gitleaks and osv-scanner runs via `execFile` argument arrays. Missing tools are marked `unavailable`; the audit continues with deterministic checks. |
| **Agents** | Recon, Secrets & Config, Auth & Access Control, Injection & Input, Dependency, and an Orchestrator that dedupes candidates. Each agent owns its module and returns the shared `Finding` shape. |
| **Verify** | Every candidate is re-read from disk. Deterministic gates, AST route context and source-to-sink taint tracing confirm or reject it. Ambiguous cases go to an LLM verifier, then rejected findings are removed from the report. |
| **Report** | Markdown with executive summary, risk score/grade, severity-sorted findings, evidence, OWASP mapping, remediation plan and scanner coverage. Downloadable as `.md` from the UI. |

Agents never trust LLM output: every response is parsed with Zod, paths are checked against the repository index, invented evidence is replaced with the real code at the claimed location, and secrets are redacted before persistence.

## Requirements

- Node.js **20+** (developed on Node 22)
- npm 10+
- Git (for repository URL scans)
- Optional: [Ollama](https://ollama.com) for LLM agents and verification
- Optional: Semgrep, Gitleaks, osv-scanner for extra scanner coverage

The app still works without Ollama or scanners, but coverage and verification quality are reduced. The UI and `/api/health` show which components are available.

## Setup

```bash
npm install
cp .env.example .env
```

### Ollama

```bash
ollama serve
ollama pull qwen2.5:7b-instruct-q4_K_M
```

The default model is `qwen2.5:7b-instruct-q4_K_M` at `http://127.0.0.1:11434`. Any instruction-following model that supports JSON output can be used:

```bash
# .env
OLLAMA_MODEL=gemma3:4b
# OLLAMA_BASE_URL=http://127.0.0.1:11434
```

Verify it is reachable:

```bash
curl http://127.0.0.1:11434/api/tags
curl http://127.0.0.1:4317/api/health
```

If Ollama is down, scans still run with deterministic agents and heuristic verification; the report records that LLM review was unavailable.

### Optional scanners

Install any subset. The app probes them at scan time and never installs anything itself.

**Semgrep** — bundled rules are used, so no Semgrep registry login or network access is required:

```bash
pipx install semgrep        # or: python -m pip install --user semgrep
semgrep --version
```

The bundled rules live in `server/scanners/rules/semgrep.yml`. To use your own rules, set `SEMGREP_CONFIG` to a local file or rules directory.

**Gitleaks** — download the binary for your platform from the Gitleaks releases page and put it on `PATH`:

```bash
gitleaks version
```

The scanner runs `gitleaks detect --no-git --redact`, so it scans the checked-out snapshot and redacts matched secrets.

**osv-scanner** — install the v2 binary (or `go install github.com/google/osv-scanner/v2/cmd/osv-scanner@latest`) and put it on `PATH`:

```bash
osv-scanner --version
```

Both osv-scanner v1 and v2 argument styles are supported. Dependency resolution is best with a committed `package-lock.json`.

When a tool is absent, its status is `unavailable` and the report says so. There is no attempt to install or execute repository code.

## Run

Development (API on `:4317`, Vite UI on `:5173` with an `/api` proxy):

```bash
npm run dev
```

Open <http://127.0.0.1:5173>.

Production-style build (Express serves the built SPA):

```bash
npm run build
npm start
```

Open <http://127.0.0.1:4317>.

### Scan from the UI

1. Paste a public `https://github.com/owner/repo` URL, or upload a `.zip` of the project.
2. Watch the per-agent timeline and stage rail. Progress is streamed over SSE with polling fallback.
3. Review the findings table. Filter by severity/status, search, and open a finding for evidence, explanation, exploit scenario, verification reason and fix.
4. Open the **Report** tab to read the rendered Markdown and download it.

Progress, findings and reports survive a server restart; interrupted scans are marked failed on startup.

### Scan from the API

```bash
# Repository URL
curl -X POST http://127.0.0.1:4317/api/scans \
  -H "Content-Type: application/json" \
  -d '{"url":"https://github.com/OWASP/NodeGoat"}'

# ZIP upload
curl -X POST http://127.0.0.1:4317/api/scans/upload \
  -F "file=@my-app.zip;type=application/zip"

# Status, findings, report
curl http://127.0.0.1:4317/api/scans/<scan-id>
curl http://127.0.0.1:4317/api/scans/<scan-id>/findings
curl http://127.0.0.1:4317/api/scans/<scan-id>/report.md -o report.md

# Live events (SSE)
curl -N http://127.0.0.1:4317/api/scans/<scan-id>/events

# Cancel a queued/running scan
curl -X POST http://127.0.0.1:4317/api/scans/<scan-id>/cancel
```

### Local sample run

The vulnerable Express fixture is a quick end-to-end check without network access:

```bash
node server/scripts/dry-run.js
```

This runs the deterministic path (no LLM) against `server/test/fixtures/vulnerable-app` and prints candidates, confirmations and rejections. It is useful for checking parser, agent and verifier changes quickly.

For a real URL scan, use the public OWASP NodeGoat app:

```bash
curl -X POST http://127.0.0.1:4317/api/scans \
  -H "Content-Type: application/json" \
  -d '{"url":"https://github.com/OWASP/NodeGoat"}'
```

In a local run with scanners unavailable, the AST recovered 19 Express routes and the pipeline confirmed the `GET /allocations/:userId` IDOR while rejecting four redirect false positives proposed by injection heuristics. That is the intended pattern: scanner/agent noise is allowed to be proposed, then grounded or dropped by the verifier.

## Verification model

The verifier is the core of the false-positive reduction:

1. **Read-back gate** — the file must still exist and be readable.
2. **Context gates** — test/fixture paths, minified bundles, `.env.example` templates and placeholder secrets are rejected.
3. **Route cross-check** — a missing-auth claim is rejected when the AST shows auth middleware or a handler auth check, and confirmed when the route truly has none.
4. **Taint tracing** — for SQL/NoSQL/XSS/SSRF/path traversal/redirect/command injection, the parser traces request input to a sink and reports sanitizers between them. Confirmed only when a source-to-sink path exists without a sanitizer.
5. **LLM adjudication** — ambiguous candidates are sent to the verifier with the route context, deterministic taint summary and a line-numbered code window. The response is Zod-validated; failures fall back to heuristics. `VERIFY_MAX_LLM` caps how many calls a scan may make.
6. **Deduplication** — findings merge only when they share a file and overlapping lines (or the same title near the same line). Nearby but distinct routes remain separate.

Rejected candidates stay available through the findings API with their rejection reason for auditability, but are excluded from the Markdown report.

### Test paths and accepted risks

Test, fixture, example, sample and docs paths are excluded from route parsing, agent scans and dependency manifests by default. Repositories commonly ship intentionally vulnerable fixtures (including this auditor's own test suite), and those are not production findings. The fixture tests and dry-run opt back in with `includeTests: true`.

For an intentional control that should not appear in reports, annotate the finding line or a nearby line:

```js
// audit-ignore: local-only control API; the server refuses non-loopback hosts
router.post('/local-control', handler);
```

The verifier rejects the finding with the supplied reason. It remains visible through the findings API for auditability but is omitted from the report. Use this only for documented accepted risk, not to silence unexplained results.

## Finding schema

Every scanner, agent, verifier and report uses the same shape:

```js
{
  id, source, cwe, owasp, severity, confidence,
  file, lineStart, lineEnd,
  evidence, explanation, exploitScenario,
  status,            // candidate | confirmed | rejected
  fix,               // optional
  title, verification
}
```

`server/schema.js` is the single source of truth: Zod validation, normalization of LLM/scanner drafts, dedupe and sorting.

## Configuration

All values are optional; see `.env.example`.

| Variable | Default | Purpose |
| --- | --- | --- |
| `PORT` | `4317` | API/server port |
| `HOST` | `127.0.0.1` | Must be loopback; the server refuses to bind publicly |
| `DATA_DIR` | `./data` | JSON scan storage |
| `CORS_ORIGIN` | `http://127.0.0.1:5173,http://localhost:5173` | Comma-separated allowed browser origins |
| `OLLAMA_BASE_URL` | `http://127.0.0.1:11434` | Ollama endpoint |
| `OLLAMA_MODEL` | `qwen2.5:7b-instruct-q4_K_M` | Model name |
| `LLM_TIMEOUT_MS` | `120000` | Per-call timeout |
| `LLM_MAX_INPUT_CHARS` | `18000` | Prompt budget |
| `LLM_NUM_CTX` | `16384` | Context window |
| `LLM_CONCURRENCY` | `1` | Parallel LLM calls |
| `VERIFY_MAX_LLM` | `24` | Max LLM verifier calls per scan |
| `ENABLE_FIXER` | `0` | Enable the optional fixer agent |
| `MAX_ZIP_BYTES` | `52428800` | Upload limit (50 MB) |
| `MAX_UNCOMPRESSED_BYTES` | `209715200` | ZIP expansion limit (200 MB) |
| `MAX_ZIP_FILES` | `5000` | ZIP entry limit |
| `MAX_REPO_FILES` | `4000` | Files indexed per scan |
| `MAX_FILE_BYTES` | `524288` | Per-file read limit |
| `MAX_CANDIDATES` | `150` | Candidate cap before verification |
| `SEMGREP_CONFIG` | bundled rules | Local Semgrep config path |
| `SCANNER_TIMEOUT_MS` | `180000` | Scanner timeout |
| `NPM_REGISTRY` | `https://registry.npmjs.org` | Registry for dependency checks |
| `SAMPLE_REPO_URL` | `https://github.com/OWASP/NodeGoat` | UI sample button |

## Security model

- **No repository execution.** No `npm install`, build, test or scanned script is run. Only read-only parsing and scanner CLIs.
- **Isolated workspaces.** Git clones use argument arrays (never a shell string) into temp directories and are deleted after the scan. ZIPs are extracted to temp and cleaned up.
- **ZIP hardening.** Zip-slip, absolute/drive paths, NUL bytes, symlinks, excluded directories, file-count and size limits are enforced.
- **Untrusted content boundaries.** Repository excerpts sent to the LLM are wrapped in per-prompt nonce delimiters with instructions to ignore embedded directions. Code is never treated as instructions.
- **Secret handling.** Evidence is redacted before storage/rendering; Gitleaks runs with `--redact`; secrets are never logged. Keep configuration in `.env`.
- **Network exposure.** The server refuses non-loopback `HOST`, checks the `Origin` header against an allowlist, sets security headers/CSP, disables `x-powered-by`, and uses strict JSON and Zod-validated inputs. The local control API is intentionally unauthenticated because it is loopback-only; those routes carry `audit-ignore` annotations.
- **Public inputs only.** URL scans accept only `https://github.com/owner/repo`; credentials in URLs, query strings and other hosts are rejected.

## Limitations

- Static analysis is not proof of absence. Business-logic flaws, runtime configuration, infrastructure and secrets outside the reviewed files are not modeled.
- JavaScript/TypeScript-centric. Express route composition is handled, including app-factory registration functions, but unusual frameworks or dynamic route construction may be missed.
- Only public GitHub repositories and ZIP uploads are supported; no private credentials.
- LLM verification is budgeted and model-dependent. A small local model can still reject a real issue or accept a subtle false positive; human review remains required.
- Scanner results depend on the installed tool versions and the bundled Semgrep rules.
- The audit is not a penetration test and does not send exploit traffic to the target.

## Project layout

```
client/                      React + Vite UI
  src/components/            dashboard, scan timeline, findings table, report
server/
  agents/                    recon, secrets, auth, injection, dependency, verifier, reporter
  parsers/                   Babel AST attack surface + taint tracing
  scanners/                  semgrep, gitleaks, osv, npm registry, dependency collection
  ingest/                    git clone, ZIP extraction, bounded repo index
  jobs/                      background queue and pipeline stages
  routes/                    scans API, SSE, health
  test/                      node:test suites and vulnerable fixtures
  schema.js                  shared Finding schema, normalization, dedupe
  llm.js                     single Ollama client with JSON + Zod retries
  storage.js                 atomic JSON storage behind one interface
  index.js                   Express app, security headers, CORS, static SPA
  scripts/dry-run.js         deterministic local diagnostic
data/                        scan JSON/reports (gitignored)
```

Core modules carry a `CORE - to be rewritten by hand` header: the schema, AST/taint parsers, agents, verifier and reporter are intentionally explicit and readable rather than framework magic.

## Tests

```bash
npm test
```

Covers schema normalization and dedupe regressions, URL/query validation, secret redaction, AST route composition (including app-factory registration and class handlers), taint tracing and sanitizers, ZIP safety/limits, verifier gates and dependency false-positive suppression.

The tests use `node:test` and need no network, Ollama or external scanners.

## Troubleshooting

- **`status: deterministic-only`** — Ollama is not reachable or the model is not pulled. Run `ollama list`, pull the model, and check `OLLAMA_BASE_URL`.
- **A scan is slow** — the first model load and each verifier call can take tens of seconds on CPU. Reduce `VERIFY_MAX_LLM`, use a smaller model, or rely on deterministic verification.
- **All scanners show `unavailable`** — install the CLIs and confirm they are on `PATH` (`semgrep --version`, `gitleaks version`, `osv-scanner --version`). Restart the server after changing `PATH`.
- **Report says findings were rejected** — rejected candidates are intentional false positives/unproven claims. Their reasons are visible in the findings API and the UI filter.
- **Port in use** — change `PORT` and update `client/vite.config.js` proxy accordingly.
