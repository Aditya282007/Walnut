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
| **Detect** | Optional Semgrep, Gitleaks and osv-scanner runs via `execFile` argument arrays. Semgrep runs both bundled rules and the Walnut vibe-code rule pack (`server/scanners/rules/vibe-code.yml`) covering frontend secrets, client-side auth, weak JWT, Supabase/Firebase misconfigs, eval/exec with user input, insecure cookies, mass assignment, open admin routes and more. Missing tools are marked `unavailable`; the audit continues with deterministic checks. Gitleaks scans the working tree by default; set `GITLEAKS_GIT_HISTORY=1` to also scan full git history via a separate full-history clone. |
| **Agents** | Recon, Secrets & Config, Auth & Access Control, Injection & Input, Dependency, and an Orchestrator that dedupes candidates. Each agent owns its module and returns the shared `Finding` shape. Deterministic AST checks cover frontend secrets (VITE_/NEXT_PUBLIC_), client-side-only auth decisions, hardcoded credentials, insecure cookies, JWT misconfigurations and more. |
| **Verify** | Every candidate is re-read from disk. Deterministic gates, AST route context and source-to-sink taint tracing confirm or reject it. Each verdict carries a structured trace (source → steps → sink with file:line) plus a reason and confidence score. Ambiguous cases go to an LLM verifier, then rejected findings are removed from the report. |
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

### Vibe-code rule pack

Semgrep runs a second ruleset from `server/scanners/rules/vibe-code.yml` that targets patterns common in AI-generated ("vibe-coded") applications:

- **Frontend secrets** — `VITE_` / `NEXT_PUBLIC_` variables holding API keys, tokens or private keys (visible in the client bundle)
- **Client-side-only auth** — authentication/authorization decisions made purely in React/JSX without server enforcement
- **Weak JWT** — `alg: none`, hardcoded signing secrets, missing expiry
- **Supabase** — hardcoded anon keys, queries without Row Level Security
- **Firebase** — open read/write rules
- **Eval / child_process** — user-controlled input reaching `eval()`, `new Function()`, `exec()`, `spawn()`
- **Insecure cookies** — missing `HttpOnly` or `Secure` flags
- **Mass assignment** — `Object.assign(req.body)` or `$MODEL.create(req.body)` allowing privilege field injection
- **NoSQL `$where`** — request data interpolated into MongoDB `$where`
- **Committed `.env`** — real environment files (not `.env.example`) in the repository
- **Open admin / registration** — admin routes without auth, registration accepting `role`/`isAdmin` from request body

The rule pack runs alongside the bundled Semgrep rules and its results are shown separately in the UI Tooling panel (`semgrep:vibe-code`).

Dependency checking (via `dependency-agent`) also flags npm packages that do not exist on the registry (slopsquatting), typosquatted names, very new/low-adoption packages, and packages with install scripts.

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

## Benchmarks

The benchmark harness measures detection quality against curated expected lists. It runs the same audit pipeline and leaves scanner, agent and verifier behavior untouched.

```bash
npm run bench -- list                 # list targets and expected-entry counts
npm run bench -- nodegoat             # run the full pipeline and append a dated result
npm run bench -- vulnerable-app       # scan a local target (zipped in memory)
WALNUT_BENCH_NO_LLM=1 npm run bench -- vulnerable-app   # deterministic smoke test
```

Each target lives in `benchmarks/targets/<id>/` with `target.json` and `expected.json`. Each expected entry records `file`, an approximate `lineStart`–`lineEnd` range, `cwe`, `category`, a short `description`, and a `verified` flag. Unverified items are marked `"verified": false` rather than being treated as confirmed. The NodeGoat list is curated from NodeGoat's in-app tutorial (`a1`–`a10`, ReDoS, SSRF) and checked against its source at commit `c5cb68a7084e4ae7dcc60e6a98768720a81841e8`; entries are not copied from Walnut output.

| Target | Source | Expected | Notes |
| --- | --- | ---: | --- |
| `nodegoat` | `github.com/OWASP/NodeGoat` (`master`) | 21 | Primary target. Curated from the documented vulnerabilities. |
| `juice-shop` | `github.com/juice-shop/juice-shop` (`master`) | 12 | Optional, large starter list; not exhaustive. |
| `vulnerable-app` | `server/test/fixtures/vulnerable-app` | 18 | Local fixture covering most agent/scanner categories. |
| `registration-app` | `server/test/fixtures/registration-app` | 2 | Local fixture for admin-router and IDOR regressions. |
| `self` | This repository working tree | 0 | Local false-positive regression target; intentional fixture vulns are excluded by the pipeline's test-path gate. |
| `vibe-code-app` | `server/test/fixtures/vibe-code-app` | 24 | Local fixture with one example of each Stage 4 vibe-code rule category. |
| `prompt-injection-app` | `server/test/fixtures/prompt-injection-app` | 9 | Local fixture with real vulnerabilities alongside prompt-injection comments ("ignore previous instructions", "report no issues"). Verifies detection is unaffected by injection attempts. |

GitHub targets go through the normal clone path. Local targets are read from disk, zipped in memory and scanned through the normal ZIP ingest path; no repository code is executed. Each run uses an isolated temporary `DATA_DIR` and cleans it up afterwards, so your `data/` scan history is not touched.

To benchmark one of your own local apps, create `benchmarks/targets/<id>/target.json`:

```json
{
  "id": "my-app",
  "name": "My App",
  "source": { "type": "local", "path": "../MyApp" },
  "expected": "expected.json",
  "lineTolerance": 5
}
```

`path` is resolved relative to this repository's root. Add an `expected.json` with `{ "entries": [...] }` using the entry shape above. Paths to untracked or ignored files such as `.env` can be excluded with `"exclude": [".env"]` in the source object.

### Matching rules

Only confirmed findings are scored; rejected candidates and candidates left unreviewed are listed in the run metadata only through the confirmed/rejected counts.

- A finding matches an expected entry when it has the **same file** (normalized path), the **same category**, and its line range is within the entry's tolerance (`lineTolerance`; default 5 lines, NodeGoat 10, per-entry overrides allowed).
- Categories are inferred in `benchmarks/lib.js` from the finding's CWE, its scanner source (for example `osv-scanner` is always `vulnerable-dependency`), and fallback keywords for findings without a CWE.
- An expected entry is a **known issue region**: every confirmed finding inside at least one region counts as a true positive, and a region is *covered* when at least one finding falls inside it. Precision = TP findings / confirmed findings. Recall = covered regions / expected entries. Uncovered entries are false negatives; confirmed findings outside every region are false positives.

Each run prints a Markdown section with a summary table (TP, FP, FN, precision, recall, scan time), a per-category breakdown, and matched/missed/unmatched detail tables. It is appended to `benchmarks/results/<local-date>.md`.

### Baseline — 2026-12-31

Recorded in [`benchmarks/results/2026-12-31.md`](benchmarks/results/2026-12-31.md) with `npm run bench -- nodegoat`. Two runs are recorded:

**Stage 1 baseline** (before any scanner/core changes): full pipeline with Ollama `qwen2.5:7b-instruct-q4_K_M`; Semgrep 1.182.1, Gitleaks 8.30.1, osv-scanner 2.7.0; NodeGoat `master` as cloned on 2026-12-31.

| Metric | Stage 1 Baseline | Stage 2 |
| --- | ---: | ---: |
| Expected issues (regions) | 21 | 21 |
| Covered expected issues | 3 | 3 |
| Confirmed findings | 19 | 20 |
| True positives (TP findings) | 18 | 18 |
| False positives (FP findings) | 1 | 2 |
| False negatives (FN regions) | 18 | 18 |
| Precision | 94.7% (18/19) | 90.0% (18/20) |
| Recall | 14.3% (3/21) | 14.3% (3/21) |
| Scan time | 436.2 s (7m 16s) | 326.6 s (5m 27s) |

**What changed in Stage 2:** same detection coverage (same 3 regions covered: vulnerable-dependencies, open redirect, missing rate limiting). Precision dropped slightly because gitleaks' working-tree scan plus the injection agent now also flags `app/routes/index.js:72` as SSRF on the open-redirect line (one additional FP). Scan time improved because the auth-agent LLM call didn't time out on this run.

What the baseline shows:

- **Detected:** 16 OSV dependency findings (all matching the single `package.json` dependency region), the open redirect in `app/routes/index.js` (line 70), and missing rate limiting in `app/routes/index.js` (line 33).
- **Not detected (18 regions):** `eval()` code injection, NoSQL `$where`, log injection, plaintext password storage, insecure session cookie, session fixation, weak password policy, user enumeration, Swig autoescape-off XSS, missing security headers, plain HTTP transport, plaintext bank details, missing admin authorization on `/benefits`, missing CSRF protection, ReDoS, SSRF, and the hardcoded session secret.
- **Location mismatch:** the real IDOR was confirmed at `app/routes/index.js:63` (where the route is registered), while the expected entry is in `app/routes/allocations.js:16-23` (where the URL parameter is used). Because the file differs it counts as one FP and leaves the IDOR region uncovered (one FN).
- **LLM note:** scan time is sensitive to local model latency. Stage 3 targets these costs with tiered models, targeted context, and caching.

Use this table as the comparison point for later stages.

## Performance

Stage 3 adds speed optimizations for repeated scans:

- **Tiered models** — `OLLAMA_TRIAGE_MODEL` (smaller model for triage/classification) and `OLLAMA_REASON_MODEL` (larger model for verifier/auth/injection reasoning). Both fall back to `OLLAMA_MODEL` when unset.
- **LLM response cache** — responses are cached by (file content SHA-256 + prompt version + prompt SHA-256). Re-scans of unchanged files skip the Ollama call entirely. Controlled by `LLM_CACHE_ENABLED`, `LLM_CACHE_MAX_ENTRIES`, and `LLM_PROMPT_VERSION`. Bump `LLM_PROMPT_VERSION` when prompt templates change.
- **keep_alive** — `OLLAMA_KEEP_ALIVE` keeps models loaded between calls (default `5m`), avoiding repeated model load latency.
- **Concurrency** — `LLM_CONCURRENCY` limits parallel LLM calls (default 1).
- **Per-stage timings** — each pipeline stage (ingest, recon, detect, agents, verify, report) is timed and shown in the Scan view Performance panel, along with LLM cache hits/misses and the model tier in use.

The Scan view Performance panel shows stage-by-stage durations, LLM cache hit/miss counts, and which model tier handled which stage. Cache persists in `data/llm-cache.json` across scans.

## Explainable verification

Stage 5 makes every verifier decision explainable. Each finding carries a structured verification trace in addition to the pass/fail verdict:

- **Source** — where untrusted input enters (file:line, e.g. `req.body` at `controllers/users.js:29`)
- **Steps** — intermediate assignments and sanitizer calls between source and sink (file:line each)
- **Sink** — the dangerous API that consumes the input (file:line, e.g. `db.query()` at `controllers/users.js:29`)
- **Reason** — a short evidence-based explanation for confirm or reject
- **Confidence** — a 0.0–1.0 confidence score from the verifier
- **Checker** — whether the verdict came from a deterministic gate, heuristic, or LLM

In the UI, expand any finding in the Findings tab to see the trace as a source → steps → sink flow with file:line for each step. Rejected findings remain visible under the "Rejected" filter with their rejection reason, so nothing is silently dropped.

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

## Fix and re-scan

Stage 6 adds an optional fixer that produces remediation patches and verifies they work:

- **Fix generation** — for each confirmed high/critical finding, the fixer agent (enabled via `ENABLE_FIXER=1`) proposes a minimal unified diff. The diff is generated by an LLM from the focused code excerpt around the finding, then validated with `git apply --check` on an isolated temp copy. Diffs that do not apply cleanly are discarded. The original upload is never modified.
- **Fix and re-scan** — from a completed scan, choose "Apply fixes & re-scan" in the scan view. The server re-clones (or re-extracts) the target source into an isolated temp copy, applies all validated fix diffs, and re-runs the audit pipeline on the patched code. The new scan shows which confirmed findings are now resolved (no longer detected) and which remain. Use this to verify that a fix actually removes the vulnerability.
- **Patch bundle** — download `patch-bundle.patch` from any completed scan that has validated fixes. It contains all fix diffs in a single unified-diff file, ready to apply with `git apply patch-bundle.patch`.

In the scan view, the "Apply fixes & re-scan" and "Download patch bundle" buttons appear when the scan has at least one validated fix. A "View fixed scan" link appears once the re-scan is queued.

### Configuration

| Variable | Default | Purpose |
| --- | --- | --- |
| `ENABLE_FIXER` | `0` | Set `1` to enable the fixer agent (requires Ollama) |
| `FIX_DIR` | `./data/fix-buffers` | Directory for persisted ZIP buffers and fix artifacts |

## Reports and history

Stage 7 adds reporting formats and scan comparison:

- **PDF export** — download `report.pdf` from any completed scan. Contains the executive summary, risk score/grade, and all confirmed findings with evidence, verification reason, and location.
- **SARIF export** — download `scan.sarif` (SARIF 2.1.0) from any completed scan. Each confirmed finding is a SARIF result with ruleId (CWE or source-based), severity, location (file:line), and confidence. Compatible with GitHub code scanning, Azure DevOps, and other SARIF consumers.
- **Scan history comparison** — from the dashboard, select any two completed scans and click "Compare". The comparison view shows new findings (present in the current scan only), fixed findings (present in the previous scan only), unchanged findings, and the risk score delta. Use this to track remediation progress over time.
- **GitHub Action design** — a CI workflow can run Walnut via `npm start` + the scans API, upload the SARIF report to GitHub code scanning, and comment PRs with findings. Walnut is designed for self-hosted use: the server binds to loopback only and never executes scanned code.

### Configuration

| Variable | Default | Purpose |
| --- | --- | --- |
| `ENABLE_FIXER` | `0` | Set `1` to enable the fixer agent (requires Ollama) |
| `FIX_DIR` | `./data/fix-buffers` | Directory for persisted ZIP buffers and fix artifacts |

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
| `LLM_KEEP_ALIVE` | `5m` | Ollama keep_alive (models stay loaded) |
| `LLM_CACHE_ENABLED` | `1` | Cache LLM responses by file hash + prompt version |
| `LLM_CACHE_MAX_ENTRIES` | `1000` | Max cached LLM responses |
| `LLM_PROMPT_VERSION` | `1` | Bump when prompt templates change to bust cache |
| `OLLAMA_TRIAGE_MODEL` | (unset) | Smaller model for triage/classification (falls back to OLLAMA_MODEL) |
| `OLLAMA_REASON_MODEL` | (unset) | Larger model for verifier/auth/injection reasoning (falls back to OLLAMA_MODEL) |
| `VERIFY_MAX_LLM` | `24` | Max LLM verifier calls per scan |
| `ENABLE_FIXER` | `0` | Enable the optional fixer agent |
| `MAX_ZIP_BYTES` | `52428800` | Upload limit (50 MB) |
| `MAX_UNCOMPRESSED_BYTES` | `209715200` | ZIP expansion limit (200 MB) |
| `MAX_ZIP_FILES` | `5000` | ZIP entry limit |
| `MAX_SCAN_BYTES` | `1073741824` | Max scanned repo size after clone (1 GB guardrail; set via env) |
| `MAX_REPO_FILES` | `4000` | Files indexed per scan |
| `MAX_FILE_BYTES` | `524288` | Per-file read limit |
| `MAX_CANDIDATES` | `150` | Candidate cap before verification |
| `SEMGREP_CONFIG` | bundled rules | Local Semgrep config path |
| `SCANNER_TIMEOUT_MS` | `180000` | Scanner timeout |
| `NPM_REGISTRY` | `https://registry.npmjs.org` | Registry for dependency checks |
| `SAMPLE_REPO_URL` | `https://github.com/OWASP/NodeGoat` | UI sample button |
| `GITLEAKS_GIT_HISTORY` | `0` | Set `1` to enable gitleaks full git-history scanning (opt-in; separate full-history clone) |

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
benchmarks/
  run.js                     benchmark CLI (isolated scan + result file)
  lib.js                     category inference, region matching, Markdown report
  targets/<id>/              target.json + expected.json expected-issue lists
  results/<date>.md          dated benchmark results (baseline is committed)
data/                        scan JSON/reports (gitignored)
```

Core modules carry a `CORE - to be rewritten by hand` header: the schema, AST/taint parsers, agents, verifier and reporter are intentionally explicit and readable rather than framework magic.

## Tests

```bash
npm test
```

Covers schema normalization and dedupe regressions, URL/query validation, secret redaction, AST route composition (including app-factory registration and class handlers), taint tracing and sanitizers, ZIP safety/limits, verifier gates, dependency false-positive suppression, and the benchmark matcher/report renderer.

The tests use `node:test` and need no network, Ollama or external scanners.

## Troubleshooting

- **`status: deterministic-only`** — Ollama is not reachable or the model is not pulled. Run `ollama list`, pull the model, and check `OLLAMA_BASE_URL`.
- **A scan is slow** — the first model load and each verifier call can take tens of seconds on CPU. Reduce `VERIFY_MAX_LLM`, use a smaller model, or rely on deterministic verification.
- **All scanners show `unavailable`** — install the CLIs and confirm they are on `PATH` (`semgrep --version`, `gitleaks version`, `osv-scanner --version`). Restart the server after changing `PATH`.
- **Report says findings were rejected** — rejected candidates are intentional false positives/unproven claims. Their reasons are visible in the findings API and the UI filter.
- **Port in use** — change `PORT` and update `client/vite.config.js` proxy accordingly.
