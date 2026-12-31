/**
 * CORE - to be rewritten by hand.
 */
import { generateJson } from '../llm.js';
import { ReporterSummarySchema, SEVERITY_RANK, formatLocation, sortFindings } from '../schema.js';
import { escapeMarkdownInline, redactEvidence, truncate } from '../utils.js';

export const name = 'Reporter';

const OWASP_LABELS = {
  'A01:2021': 'Broken Access Control',
  'A02:2021': 'Cryptographic Failures',
  'A03:2021': 'Injection',
  'A04:2021': 'Insecure Design',
  'A05:2021': 'Security Misconfiguration',
  'A06:2021': 'Vulnerable and Outdated Components',
  'A07:2021': 'Identification and Authentication Failures',
  'A08:2021': 'Software and Data Integrity Failures',
  'A09:2021': 'Security Logging and Monitoring Failures',
  'A10:2021': 'Server-Side Request Forgery',
};

const WEIGHT = { critical: 40, high: 18, medium: 7, low: 2.5, info: 0.5 };

export function riskScore(confirmed) {
  const raw = confirmed.reduce((sum, finding) => sum + (WEIGHT[finding.severity] ?? 2), 0);
  const score = Math.min(100, Math.round(100 * (1 - Math.exp(-raw / 55))));
  const grade = score >= 75 ? 'F' : score >= 50 ? 'D' : score >= 25 ? 'C' : score >= 10 ? 'B' : 'A';
  return { score, grade, raw };
}

function severityCounts(findings) {
  return findings.reduce(
    (counts, finding) => ({ ...counts, [finding.severity]: counts[finding.severity] + 1 }),
    { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
  );
}

function scannerTable(scan, stack) {
  const scanners = scan.scanners ?? {};
  const rows = [
    ['Semgrep', scanners.semgrep],
    ['Gitleaks', scanners.gitleaks],
    ['osv-scanner', scanners.osv],
    ['npm registry', scan.registryChecked ? { status: 'ok', version: null, findings: null, error: scan.registryErrors ? `${scan.registryErrors} lookup error(s)` : null } : { status: 'unavailable' }],
  ];
  return [
    '| Tool | Status | Version | Signals |',
    '| --- | --- | --- | --- |',
    ...rows.map(([name_, info]) => {
      const status = info?.status ?? 'not run';
      const icon = status === 'ok' ? 'ok' : status === 'unavailable' ? 'unavailable (skipped)' : status;
      return `| ${name_} | ${icon} | ${escapeMarkdownInline(info?.version ?? '—')} | ${info?.findings ?? '—'} |`;
    }),
    '',
    `LLM: \`${escapeMarkdownInline(scan.llm?.model ?? 'n/a')}\` ${scan.llm?.available ? '(available)' : '(unavailable — deterministic analysis used)'}`,
    '',
    stack?.validation ? `Input validation: ${stack.validation}` : 'Input validation library: none detected',
  ].join('\n');
}

function recommendationFor(finding) {
  const cwe = finding.cwe ?? '';
  if (cwe === 'CWE-798' || cwe === 'CWE-522') {
    return 'Rotate every exposed credential immediately, purge it from git history (git filter-repo/BFG), and load secrets from the environment or a secret manager.';
  }
  if (cwe === 'CWE-306') {
    return 'Protect sensitive and admin routes with a central authentication middleware and explicit per-role authorization checks. Add regression tests that assert 401/403 for anonymous requests.';
  }
  if (['CWE-639', 'CWE-269', 'CWE-915'].includes(cwe)) {
    return 'Enforce object-level authorization on every read/write, derive identity from the session (never request fields), and allowlist writable model fields.';
  }
  if (['CWE-89', 'CWE-943'].includes(cwe)) {
    return 'Validate request bodies with a schema, coerce types, and use parameterized queries/ORM bindings. Reject query operators in user input.';
  }
  if (['CWE-79'].includes(cwe)) {
    return 'Rely on framework auto-escaping, sanitize rich HTML with DOMPurify, and add a restrictive Content-Security-Policy.';
  }
  if (['CWE-22', 'CWE-918', 'CWE-78', 'CWE-94'].includes(cwe)) {
    return 'Treat all request data as hostile at the sink: resolve and contain filesystem paths, allowlist outbound hosts, and use execFile with argument arrays instead of shell strings.';
  }
  if (cwe === 'CWE-352') {
    return 'Add CSRF tokens to cookie-authenticated mutations and set SameSite=Lax/Strict on session cookies.';
  }
  if (cwe === 'CWE-307') {
    return 'Apply rate limiting and account lockout/backoff to login, registration and password-reset endpoints.';
  }
  if (cwe === 'CWE-942') {
    return 'Replace wildcard CORS with an explicit origin allowlist, and never combine credentialed requests with reflected origins.';
  }
  if (['CWE-1004', 'CWE-693', 'CWE-209', 'CWE-16'].includes(cwe)) {
    return 'Harden defaults: HttpOnly/Secure/SameSite cookies, helmet security headers, generic error responses, and no debug/stack output in production.';
  }
  if (['CWE-1104', 'CWE-829'].includes(cwe)) {
    return 'Pin and review dependencies, maintain a lockfile, run npm audit/OSV in CI, and verify every package name against the official registry before install.';
  }
  return 'Review the finding, add a targeted regression test, and apply the suggested fix before the next deployment.';
}

function fenceFor(file) {
  if (/\.(?:ts|tsx)$/.test(file)) return 'ts';
  if (/\.(?:jsx)$/.test(file)) return 'jsx';
  if (/\.(?:js|mjs|cjs)$/.test(file)) return 'js';
  if (/\.json$/.test(file)) return 'json';
  if (/\.(?:yml|yaml)$/.test(file)) return 'yaml';
  if (/\.prisma$/.test(file)) return 'prisma';
  if (/\.sql$/.test(file)) return 'sql';
  return 'text';
}

function codeBlock(text, language = 'text') {
  const value = String(text ?? '').slice(0, 4000);
  const ticks = value.includes('```') ? '````' : '```';
  return `${ticks}${language}\n${value}\n${ticks}`;
}

function findingSection(finding, index) {
  const lines = [];
  const title = escapeMarkdownInline(finding.title ?? finding.explanation.split(/[.\n]/)[0] ?? 'Finding');
  lines.push(`### ${index}. ${title}`);
  lines.push('');
  lines.push(
    `**Severity:** ${finding.severity.toUpperCase()} · **Confidence:** ${Math.round(finding.confidence * 100)}% · **Status:** ${finding.status}`,
  );
  lines.push(
    `**Location:** \`${escapeMarkdownInline(formatLocation(finding))}\` · **Source:** ${escapeMarkdownInline(finding.source)}`,
  );
  const mappings = [];
  if (finding.cwe) mappings.push(finding.cwe);
  if (finding.owasp) mappings.push(`${finding.owasp} ${OWASP_LABELS[finding.owasp] ?? ''}`.trim());
  if (mappings.length) lines.push(`**Mapping:** ${mappings.join(' · ')}`);
  lines.push('');
  if (finding.evidence) {
    lines.push('**Evidence**');
    lines.push('');
    lines.push(codeBlock(redactEvidence(finding.evidence), fenceFor(finding.file)));
    lines.push('');
  }
  lines.push('**Why it matters**');
  lines.push('');
  lines.push(finding.explanation || 'No explanation supplied.');
  lines.push('');
  if (finding.exploitScenario) {
    lines.push('**Exploit scenario**');
    lines.push('');
    lines.push(finding.exploitScenario);
    lines.push('');
  }
  if (finding.verification?.reason) {
    lines.push(
      `**Verification:** ${finding.verification.by === 'llm' ? 'LLM + deterministic trace' : finding.verification.by} — ${finding.verification.reason}`,
    );
    lines.push('');
  }
  if (finding.fix) {
    lines.push('**Recommended fix**');
    lines.push('');
    if (/^---\s/m.test(finding.fix) && /^\+\+\+\s/m.test(finding.fix)) {
      lines.push(codeBlock(finding.fix, 'diff'));
    } else {
      lines.push(finding.fix);
    }
    lines.push('');
  }
  lines.push('---');
  lines.push('');
  return lines.join('\n');
}

function deterministicSummary(displayName, confirmed, counts, risk, attackSummary) {
  const total = confirmed.length;
  if (total === 0) {
    return `The audit of **${displayName}** did not confirm any vulnerabilities. ${attackSummary.routes ?? 0} routes and ${attackSummary.files ?? 0} files were analyzed. This is not proof that the application is secure: unavailable scanners, unparsed frameworks and logic flaws outside the reviewed paths can still hide issues.`;
  }
  const areas = [...new Set(confirmed.map((finding) => (finding.owasp ? OWASP_LABELS[finding.owasp] : 'Security defects')))].slice(0, 3);
  const top = sortFindings(confirmed).slice(0, 3).map((finding) => `**${escapeMarkdownInline(finding.title ?? finding.cwe ?? 'Finding')}** (${formatLocation(finding)})`);
  return `The audit of **${displayName}** confirmed **${total}** vulnerabilities: **${counts.critical} critical**, **${counts.high} high**, **${counts.medium} medium**, **${counts.low} low** and **${counts.info} informational**. The overall risk score is **${risk.score}/100 (grade ${risk.grade})**. The review covered ${attackSummary.routes ?? 0} Express routes (${attackSummary.authCoverage ?? 0}% with detected auth) across ${attackSummary.files ?? 0} analyzed files. The main risk areas are ${areas.join(', ')}. Highest-priority items: ${top.join(', ')}.`;
}

function scopeSection(scan, stack, attackSummary, countsAll) {
  const source = scan.source?.type === 'url' ? scan.source.url : scan.source?.name ?? 'uploaded archive';
  return [
    '## Scope & coverage',
    '',
    `- **Repository:** ${escapeMarkdownInline(source)}`,
    `- **Scan ID:** \`${scan.id}\``,
    `- **Started:** ${scan.createdAt}`,
    `- **Files analyzed:** ${scan.stats?.files ?? attackSummary.files ?? 0} (${Math.round((scan.stats?.bytes ?? 0) / 1024)} KB)`,
    `- **Routes parsed:** ${attackSummary.routes ?? 0} — ${attackSummary.protectedRoutes ?? 0} with auth, ${attackSummary.unprotectedRoutes ?? 0} without detected auth, ${attackSummary.sensitiveUnprotected ?? 0} sensitive unprotected`,
    `- **Data models:** ${attackSummary.models ?? 0}`,
    `- **Stack:** ${[...(stack?.frameworks ?? [])].join(', ') || 'not fingerprinted'}`,
    `- **Candidates verified:** ${countsAll.candidateInput ?? 0} → **${countsAll.confirmed} confirmed**, ${countsAll.rejected} rejected`,
    '',
    '### Tool coverage',
    '',
    scannerTable(scan, stack),
    '',
  ].join('\n');
}

function owaspSection(confirmed) {
  const counts = new Map();
  for (const finding of confirmed) {
    const key = finding.owasp ?? 'Unmapped';
    counts.set(key, (counts.get(key) ?? 0) + 1);
  }
  const rows = [...counts.entries()].sort((a, b) => b[1] - a[1]);
  return [
    '## OWASP Top 10 mapping',
    '',
    '| Category | Findings |',
    '| --- | ---: |',
    ...(rows.length
      ? rows.map(([key, count]) => `| ${key}${OWASP_LABELS[key] ? ` — ${OWASP_LABELS[key]}` : ''} | ${count} |`)
      : ['| No confirmed mappings | 0 |']),
    '',
  ].join('\n');
}

function recommendationsSection(confirmed) {
  const unique = [];
  for (const finding of sortFindings(confirmed)) {
    const recommendation = recommendationFor(finding);
    if (!unique.includes(recommendation)) unique.push(recommendation);
    if (unique.length >= 8) break;
  }
  if (unique.length === 0) unique.push('Keep dependencies patched and re-run this audit after significant changes.');
  return [
    '## Recommended remediation plan',
    '',
    ...unique.map((item, index) => `${index + 1}. ${item}`),
    '',
    'Prioritize critical and high findings that are reachable without authentication, then rotate exposed credentials. Re-run the audit after fixes to confirm the findings are resolved.',
    '',
  ].join('\n');
}

export async function run(context) {
  const { scan, stack, attackSurface, confirmed, rejected, allFindings } = context;
  context.progress({ agent: name, status: 'started', message: 'Building the final Markdown report…' });

  const sorted = sortFindings(confirmed);
  const counts = severityCounts(sorted);
  const risk = riskScore(sorted);
  const displayName = scan.source?.type === 'url'
    ? scan.source.url.replace(/^https:\/\/(www\.)?github\.com\//, '')
    : scan.source?.name ?? 'uploaded repository';
  const attackSummary = {
    routes: attackSurface?.stats?.routes ?? 0,
    protectedRoutes: attackSurface?.stats?.protectedRoutes ?? 0,
    unprotectedRoutes: attackSurface?.stats?.unprotectedRoutes ?? 0,
    sensitiveUnprotected: attackSurface?.stats?.sensitiveUnprotected ?? 0,
    models: attackSurface?.stats?.models ?? 0,
    authCoverage: attackSurface?.authCoverage ?? 0,
    files: scan.stats?.files ?? 0,
  };

  let assessment = '';
  if (context.hasLlm) {
    try {
      const response = await generateJson({
        label: 'reporter-summary',
        system: 'You write concise security audit executive summaries. Use only the supplied aggregate facts. Do not invent vulnerabilities, counts or code. Return JSON only.',
        prompt: `Write a 2-3 sentence assessment for a security audit with these exact confirmed counts: ${JSON.stringify(counts)}. Risk score ${risk.score}/100 (grade ${risk.grade}). Top confirmed issues: ${sorted.slice(0, 5).map((finding) => `${finding.title ?? finding.cwe} (${finding.severity})`).join('; ') || 'none'}. Explain the practical risk and what to fix first. Do not repeat the numeric summary verbatim. Return {"summary":"..."} .`,
        schema: ReporterSummarySchema,
        numPredict: 260,
        timeoutMs: 60_000,
      });
      assessment = response.summary;
    } catch {
      context.progress({ agent: name, status: 'warning', message: 'Executive summary LLM failed; using deterministic summary' });
    }
  }

  const lines = [];
  lines.push('# AI Security Audit Report');
  lines.push('');
  lines.push(`**Repository:** ${escapeMarkdownInline(displayName)}  `);
  lines.push(`**Generated:** ${new Date().toISOString()}  `);
  lines.push(`**Audit engine:** AI Security Auditor v0.1 (agents + semgrep/gitleaks/osv-scanner)  `);
  lines.push(`**Scan ID:** \`${scan.id}\``);
  lines.push('');
  lines.push('## Executive summary');
  lines.push('');
  lines.push(deterministicSummary(escapeMarkdownInline(displayName), sorted, counts, risk, attackSummary));
  lines.push('');
  if (assessment) {
    lines.push(`**Assessment:** ${assessment.replace(/\s+/g, ' ').trim()}`);
    lines.push('');
  }
  lines.push('| Risk score | Grade | Confirmed | Critical | High | Medium | Low | Info |');
  lines.push('| ---: | :---: | ---: | ---: | ---: | ---: | ---: | ---: |');
  lines.push(`| **${risk.score}/100** | **${risk.grade}** | ${sorted.length} | ${counts.critical} | ${counts.high} | ${counts.medium} | ${counts.low} | ${counts.info} |`);
  lines.push('');
  lines.push(scopeSection(scan, stack, attackSummary, {
    candidateInput: allFindings?.length ?? sorted.length,
    confirmed: sorted.length,
    rejected: rejected.length,
  }));
  lines.push('## Confirmed findings');
  lines.push('');
  if (sorted.length === 0) {
    lines.push('No vulnerabilities were confirmed by the verifier.');
    lines.push('');
  } else {
    sorted.forEach((finding, index) => lines.push(findingSection(finding, index + 1)));
  }
  lines.push(owaspSection(sorted));
  lines.push(recommendationsSection(sorted));
  lines.push('## Appendix');
  lines.push('');
  lines.push(`- Verification rejected **${rejected.length}** candidate(s) as false positives or unproven. Rejected candidates are excluded from this report.`);
  const unavailable = Object.entries(scan.scanners ?? {})
    .filter(([, info]) => info.status === 'unavailable')
    .map(([key]) => key);
  if (unavailable.length) {
    lines.push(`- Unavailable scanners: ${unavailable.join(', ')}. Install them for broader coverage (see README).`);
  }
  if (attackSurface?.parseErrors?.length) {
    lines.push(`- ${attackSurface.parseErrors.length} file(s) could not be parsed by the AST; routes in those files may be missing from auth coverage.`);
  }
  lines.push('- Static analysis cannot prove the absence of vulnerabilities. Business-logic flaws, infrastructure configuration and runtime secrets were not fully modeled.');
  lines.push('- Repository content was treated as untrusted; no repository code or install scripts were executed.');
  lines.push('');
  lines.push('_Generated by AI Security Auditor. Findings are evidence-backed candidates for human review, not a substitute for a professional penetration test._');
  lines.push('');

  const markdown = lines.join('\n');
  context.progress({
    agent: name,
    status: 'done',
    message: `Report generated: ${sorted.length} confirmed finding(s), risk ${risk.score}/100 (${risk.grade})`,
    counts: sorted.length,
  });
  return { markdown, riskScore: risk.score, grade: risk.grade, counts };
}
