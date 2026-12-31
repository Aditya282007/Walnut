/**
 * CORE - to be rewritten by hand.
 *
 * Single shared Finding schema. Every scanner, agent, verifier and report
 * reads/writes only this shape. LLM output is treated as an untrusted draft and
 * must pass through normalizeDraft() -> FindingSchema before it is persisted.
 */
import { z } from 'zod';

export const SEVERITIES = /** @type {const} */ (['critical', 'high', 'medium', 'low', 'info']);
export const STATUSES = /** @type {const} */ (['candidate', 'confirmed', 'rejected']);
export const SeveritySchema = z.enum(SEVERITIES);
export const StatusSchema = z.enum(STATUSES);

export const VerificationSchema = z
  .object({
    reason: z.string().max(4000).default(''),
    confidence: z.number().min(0).max(1),
    by: z.enum(['llm', 'heuristic', 'scanner', 'deterministic']).default('heuristic'),
    taint: z.string().max(2000).optional(),
    trace: z
      .object({
        source: z
          .object({
            file: z.string().min(1),
            line: z.number().int().nonnegative(),
            expression: z.string().max(500).default(''),
            kind: z.string().max(80).default(''),
          })
          .nullable()
          .optional(),
        steps: z
          .array(
            z.object({
              file: z.string().min(1),
              line: z.number().int().nonnegative(),
              expression: z.string().max(500).default(''),
              kind: z.string().max(80).default(''),
            }),
          )
          .default([]),
        sink: z
          .object({
            file: z.string().min(1),
            line: z.number().int().nonnegative(),
            expression: z.string().max(500).default(''),
            kind: z.string().max(80).default(''),
          })
          .nullable()
          .optional(),
      })
      .optional(),
  })
  .strict();

export const FindingSchema = z
  .object({
    id: z.string().min(1).max(120),
    source: z.string().min(1).max(160),
    cwe: z.string().regex(/^CWE-\d+$/).nullable().default(null),
    owasp: z
      .string()
      .regex(/^A\d{2}:\d{4}$/)
      .nullable()
      .default(null),
    severity: SeveritySchema,
    confidence: z.number().min(0).max(1),
    file: z.string().min(1).max(1000),
    lineStart: z.number().int().nonnegative().nullable().default(null),
    lineEnd: z.number().int().nonnegative().nullable().default(null),
    evidence: z.string().max(12_000).default(''),
    explanation: z.string().max(8000).default(''),
    exploitScenario: z.string().max(8000).default(''),
    status: StatusSchema.default('candidate'),
    fix: z.string().max(20_000).nullable().optional(),
    title: z.string().max(300).optional(),
    verification: VerificationSchema.optional(),
  })
  .strict();

/** Shape an agent/scanner may return. id/status are assigned server-side. */
export const FindingDraftSchema = z
  .object({
    source: z.string().min(1).max(160).optional(),
    cwe: z
      .union([z.string(), z.number(), z.null()])
      .optional()
      .transform((value) => normalizeCwe(value)),
    owasp: z
      .union([z.string(), z.null()])
      .optional()
      .transform((value) => normalizeOwasp(value)),
    severity: z
      .union([z.string(), z.null()])
      .optional()
      .transform((value) => normalizeSeverity(value)),
    confidence: z
      .union([z.number(), z.string(), z.null()])
      .optional()
      .transform((value) => normalizeConfidence(value)),
    file: z.string().min(1).max(1000),
    lineStart: z
      .union([z.number(), z.string(), z.null()])
      .optional()
      .transform((value) => normalizeLine(value)),
    lineEnd: z
      .union([z.number(), z.string(), z.null()])
      .optional()
      .transform((value) => normalizeLine(value)),
    evidence: z.string().max(12_000).optional().default(''),
    explanation: z.string().max(8000).optional().default(''),
    exploitScenario: z.string().max(8000).optional().default(''),
    title: z.string().max(300).optional(),
    fix: z.string().max(20_000).nullable().optional(),
  });

/** The only accepted LLM response for any finding-producing agent. */
export const AgentResponseSchema = z
  .union([
    z.array(FindingDraftSchema),
    z.object({ findings: z.array(FindingDraftSchema) }),
  ])
  .transform((value) => (Array.isArray(value) ? value : value.findings));

export const VerifierResponseSchema = z
  .object({
    status: z.enum(['confirmed', 'rejected']),
    confidence: z.union([z.number(), z.string()]).transform(normalizeConfidence),
    reason: z.string().min(1).max(3000),
    exploitScenario: z.string().max(3000).optional().default(''),
    cwe: z
      .union([z.string(), z.number(), z.null()])
      .optional()
      .transform(normalizeCwe),
    severity: z
      .union([z.string(), z.null()])
      .optional()
      .transform(normalizeSeverity),
  });

export const ReporterSummarySchema = z
  .object({
    summary: z.string().min(20).max(4000),
  });

export const FixResponseSchema = z
  .object({
    diff: z.string().min(10).max(20_000),
    explanation: z.string().max(1500).optional().default(''),
  });

/* ------------------------------------------------------------------ */
/* Input validation                                                    */
/* ------------------------------------------------------------------ */

// Accepts all valid GitHub repo URL forms:
//   https://github.com/o/r, https://github.com/o/r/, https://github.com/o/r.git,
//   https://www.github.com/o/r, https://github.com/o/r/tree/branch-name,
//   github.com/o/r (no scheme)
// Rejects http:// and all other schemes, other hosts, IPs, localhost, shell metacharacters.
const githubUrlInput = /^(?:https:\/\/(?:www\.)?github\.com\/|github\.com\/)[a-zA-Z0-9_.-]+\/[a-zA-Z0-9_.-]+(?:\.git)?(?:\/tree\/[a-zA-Z0-9_.-]+)?\/?$/i;

/** Normalize any accepted GitHub URL form into { url, branch? }. */
export function normalizeGitHubUrl(input) {
  const trimmed = input.trim();

  if (trimmed.length === 0) {
    throw new Error('Invalid GitHub URL: empty URL');
  }
  if (trimmed.length > 300) {
    throw new Error('Invalid GitHub URL: URL too long (max 300 characters)');
  }
  if (trimmed.startsWith('-')) {
    throw new Error('Invalid GitHub URL: cannot start with "-" (option injection)');
  }

  // Reject any scheme that is not https://. No scheme is allowed (normalized to https://).
  const schemeMatch = trimmed.match(/^([a-zA-Z][a-zA-Z0-9+.-]*):\/\//i);
  if (schemeMatch) {
    if (!/^https$/i.test(schemeMatch[1])) {
      throw new Error(
        `Invalid GitHub URL: scheme "${schemeMatch[1]}" is not supported. Only https://github.com is allowed.`,
      );
    }
  }

  // Strip scheme and www.
  let withoutScheme = trimmed.replace(/^https?:\/\//i, '').replace(/^www\./i, '');

  if (!withoutScheme.startsWith('github.com/')) {
    throw new Error('Invalid GitHub URL: only github.com is allowed (no IPs, localhost, or other hosts)');
  }

  const path = withoutScheme.slice('github.com/'.length);
  const parts = path.split('/').filter(Boolean);

  if (parts.length < 2 || !parts[0] || !parts[1]) {
    throw new Error('Invalid GitHub URL: expected owner/repo');
  }

  const owner = parts[0].replace(/\/$/, '');
  const repo = parts[1].replace(/\.git$/, '').replace(/\/$/, '');

  if (!/^[a-zA-Z0-9_.-]+$/.test(owner) || !/^[a-zA-Z0-9_.-]+$/.test(repo)) {
    throw new Error('Invalid GitHub URL: owner and repository contain invalid characters');
  }

  let branch;
  if (parts.length >= 4 && parts[2] === 'tree') {
    branch = parts[3];
    if (!branch || !/^[a-zA-Z0-9_.-]+$/.test(branch)) {
      throw new Error('Invalid GitHub URL: branch name contains invalid characters');
    }
  } else if (parts.length > 2) {
    throw new Error('Invalid GitHub URL: unexpected path after owner/repo');
  }

  const url = `https://github.com/${owner}/${repo}`;
  return { url, branch };
}

export const UrlScanRequestSchema = z
  .object({
    type: z.literal('url').optional().default('url'),
    url: z
      .string()
      .trim()
      .max(300)
      .regex(githubUrlInput, 'Only public github.com/owner/repo URLs are supported')
      .refine((value) => !value.includes('@'), 'Credentials in URLs are not allowed'),
  })
  .strict();

export const ScanIdSchema = z.string().regex(/^scan_[a-z0-9_]{6,80}$/i, 'Invalid scan id');

export const FindingsQuerySchema = z
  .object({
    severity: SeveritySchema.optional(),
    status: StatusSchema.optional(),
    q: z.string().max(200).optional(),
  })
  .strict();

/* ------------------------------------------------------------------ */
/* Normalisation helpers                                               */
/* ------------------------------------------------------------------ */

const CWE_ALIASES = {
  798: 'CWE-798',
  259: 'CWE-798',
  hardcoded: 'CWE-798',
  942: 'CWE-942',
  1004: 'CWE-1004',
  693: 'CWE-693',
  306: 'CWE-306',
  862: 'CWE-862',
  639: 'CWE-639',
  269: 'CWE-269',
  307: 'CWE-307',
  89: 'CWE-89',
  943: 'CWE-943',
  79: 'CWE-79',
  352: 'CWE-352',
  918: 'CWE-918',
  22: 'CWE-22',
  78: 'CWE-78',
  94: 'CWE-94',
  1104: 'CWE-1104',
  829: 'CWE-829',
  200: 'CWE-200',
  16: 'CWE-16',
  601: 'CWE-601',
  522: 'CWE-522',
};

export function normalizeCwe(value) {
  if (value === null || value === undefined || value === '') return null;
  const text = String(value).trim();
  const exact = text.match(/CWE[-_ ]?(\d{1,5})/i);
  if (exact) return `CWE-${Number.parseInt(exact[1], 10)}`;
  if (/^\d{1,5}$/.test(text)) return `CWE-${Number.parseInt(text, 10)}`;
  const alias = CWE_ALIASES[text.toLowerCase()];
  return alias ?? null;
}

export function normalizeOwasp(value) {
  if (!value) return null;
  const text = String(value).trim();
  const match = text.match(/A(0?\d{1,2})[:.\s-]*(20\d{2})/i);
  if (match) {
    const num = String(Number.parseInt(match[1], 10)).padStart(2, '0');
    return `A${num}:${match[2]}`;
  }
  const short = text.match(/^A(0?\d{1,2})$/i);
  if (short) return `A${String(Number.parseInt(short[1], 10)).padStart(2, '0')}:2021`;
  return null;
}

export function normalizeSeverity(value) {
  const text = String(value ?? '').trim().toLowerCase();
  if (SEVERITIES.includes(text)) return text;
  if (['error', 'err', 'blocker', 'urgent'].includes(text)) return 'high';
  if (['warning', 'warn', 'moderate'].includes(text)) return 'medium';
  if (['informational', 'note', 'none'].includes(text)) return 'info';
  if (['crit'].includes(text)) return 'critical';
  return 'medium';
}

export function normalizeConfidence(value) {
  if (value === null || value === undefined || value === '') return 0.5;
  let num = Number(value);
  if (!Number.isFinite(num)) return 0.5;
  if (num > 1 && num <= 100) num /= 100;
  return Math.max(0, Math.min(1, num));
}

export function normalizeLine(value) {
  if (value === null || value === undefined || value === '') return null;
  if (typeof value === 'number') return Number.isInteger(value) && value > 0 ? value : null;
  const text = String(value).trim();
  if (text.startsWith('-')) return null;
  const num = Number.parseInt(text.replace(/[^\d]/g, ''), 10);
  return Number.isFinite(num) && num > 0 ? num : null;
}

const safeSlug = (value) =>
  String(value ?? '')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-|-$/g, '')
    .slice(0, 50);

function defaultTitle(draft) {
  const explicit = String(draft.title ?? '').trim();
  if (explicit) return explicit.slice(0, 300);
  const explanation = String(draft.explanation ?? '').replace(/\s+/g, ' ').trim();
  if (!explanation) return undefined;
  const sentence = explanation.split(/(?<=[.!?])\s/)[0] ?? explanation;
  return sentence.slice(0, 160);
}

/** Convert an untrusted LLM/scanner draft into a fully valid Finding. */
export function finalizeFinding(draft, { source, index = 0, status = 'candidate' } = {}) {
  const parsedDraft = FindingDraftSchema.parse(draft);
  const lineStart = parsedDraft.lineStart ?? null;
  const lineEnd = parsedDraft.lineEnd ?? lineStart;
  const finding = FindingSchema.parse({
    id: `f_${safeSlug(source)}_${Date.now().toString(36)}_${index}_${Math.random()
      .toString(36)
      .slice(2, 7)}`,
    source: source ?? parsedDraft.source ?? 'unknown',
    cwe: parsedDraft.cwe ?? null,
    owasp: parsedDraft.owasp ?? null,
    severity: parsedDraft.severity,
    confidence: parsedDraft.confidence,
    file: parsedDraft.file.replace(/\\/g, '/').replace(/^\.?\//, ''),
    lineStart,
    lineEnd: lineEnd !== null && lineStart !== null ? Math.max(lineStart, lineEnd) : lineEnd,
    evidence: parsedDraft.evidence ?? '',
    explanation: parsedDraft.explanation ?? '',
    exploitScenario: parsedDraft.exploitScenario ?? '',
    status,
    title: defaultTitle(parsedDraft),
    fix: parsedDraft.fix ?? null,
  });
  return finding;
}

export function toPublicFinding(finding) {
  return FindingSchema.parse(finding);
}

export const SEVERITY_WEIGHT = { critical: 10, high: 6, medium: 3, low: 1, info: 0.2 };
export const SEVERITY_RANK = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
export const SEVERITY_SCORE = { critical: 40, high: 20, medium: 8, low: 3, info: 1 };

export function sortFindings(findings) {
  return [...findings].sort((a, b) => {
    const severity = SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity];
    if (severity !== 0) return severity;
    return b.confidence - a.confidence;
  });
}

function normalizeForMatch(value) {
  return String(value ?? '')
    .toLowerCase()
    .replace(/[`'"]/g, '')
    .replace(/[^a-z0-9]+/g, ' ')
    .trim();
}

const FINDING_CATEGORIES = [
  ['open-redirect', /open redirect|unvalidated redirect/i],
  ['sql-injection', /\bsql injection\b/i],
  ['nosql-injection', /\bnosql injection\b/i],
  ['xss', /\bxss\b|cross-site scripting/i],
  ['path-traversal', /path traversal|directory traversal/i],
  ['ssrf', /\bssrf\b|server-side request forgery/i],
  ['command-injection', /command injection|os command/i],
  ['idor', /\bidor\b|insecure direct object/i],
  ['csrf', /\bcsrf\b|cross-site request forgery/i],
];

function findingCategory(finding) {
  const text = `${finding.title ?? ''} ${finding.explanation ?? ''}`;
  return FINDING_CATEGORIES.find(([, pattern]) => pattern.test(text))?.[0] ?? null;
}

/**
 * Merge findings that describe the same issue. Operates on overlapping lines
 * in the same file, never merges different CWEs (except null), and combines
 * sources instead of emitting scanner+agent duplicates.
 */
export function dedupeFindings(findings) {
  const result = [];
  for (const finding of findings) {
    const existing = result.find((candidate) => {
      if (candidate.file !== finding.file) return false;
      if (candidate.cwe && finding.cwe && candidate.cwe !== finding.cwe) return false;
      const aStart = candidate.lineStart ?? null;
      const bStart = finding.lineStart ?? null;
      const aEnd = candidate.lineEnd ?? aStart;
      const bEnd = finding.lineEnd ?? bStart;
      // Merge only when the locations actually overlap (allowing one line of
      // slack). Nearby routes are distinct findings, not scanner/agent dupes.
      const overlaps =
        aStart !== null &&
        bStart !== null &&
        Math.max(aStart, bStart) <= Math.min(aEnd, bEnd) + 1;
      const sameTitle =
        normalizeForMatch(candidate.title) === normalizeForMatch(finding.title) &&
        normalizeForMatch(finding.title).length > 3;
      if (sameTitle) {
        if (aStart === null || bStart === null) return true;
        return Math.abs(aStart - bStart) <= 4;
      }
      // One side may omit the CWE (common for LLM drafts): merge a nearby
      // finding from the same vulnerability family instead of double-reporting.
      const sameCategory =
        (!candidate.cwe || !finding.cwe) &&
        findingCategory(candidate) !== null &&
        findingCategory(candidate) === findingCategory(finding) &&
        aStart !== null &&
        bStart !== null &&
        Math.abs(aStart - bStart) <= 6;
      if (sameCategory) return true;
      return overlaps;
    });

    if (!existing) {
      result.push({ ...finding });
      continue;
    }

    const sources = new Set(
      `${existing.source} + ${finding.source}`
        .split(/\s*\+\s*/)
        .map((item) => item.trim())
        .filter(Boolean),
    );
    existing.source = [...sources].join(' + ');
    if (SEVERITY_RANK[finding.severity] < SEVERITY_RANK[existing.severity]) {
      existing.severity = finding.severity;
    }
    existing.confidence = Math.max(existing.confidence, finding.confidence);
    if ((finding.evidence?.length ?? 0) > (existing.evidence?.length ?? 0)) {
      existing.evidence = finding.evidence;
    }
    if ((finding.explanation?.length ?? 0) > (existing.explanation?.length ?? 0)) {
      existing.explanation = finding.explanation;
    }
    if ((finding.exploitScenario?.length ?? 0) > (existing.exploitScenario?.length ?? 0)) {
      existing.exploitScenario = finding.exploitScenario;
    }
    if (!existing.title && finding.title) existing.title = finding.title;
    if (!existing.cwe && finding.cwe) existing.cwe = finding.cwe;
    if (!existing.owasp && finding.owasp) existing.owasp = finding.owasp;
    if (!existing.fix && finding.fix) existing.fix = finding.fix;
    if (finding.status === 'confirmed') existing.status = 'confirmed';
    if (finding.verification && !existing.verification) existing.verification = finding.verification;
  }
  return sortFindings(result);
}

export function formatLocation(finding) {
  if (!finding.lineStart) return finding.file;
  return finding.lineEnd && finding.lineEnd !== finding.lineStart
    ? `${finding.file}:${finding.lineStart}-${finding.lineEnd}`
    : `${finding.file}:${finding.lineStart}`;
}
