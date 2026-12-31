/**
 * CORE - to be rewritten by hand.
 *
 * Lightweight, deterministic source-to-sink tracing used by the Verifier to
 * ground LLM decisions. It complements the Babel route map; it intentionally
 * favours explainability over soundness and never executes target code.
 */

const SOURCE_RE = /\breq\s*(?:\.\s*(body|query|params|headers|cookies|files?|file)|\[\s*['"](body|query|params|headers|cookies|files?)['"]\s*\])/gi;
const ASSIGN_RE = /(?:const|let|var)\s+(\w+)\s*=\s*req\s*\.\s*(body|query|params|headers|cookies|files?)/g;
const DESTRUCTURE_RE = /(?:const|let|var)\s*\{([^}]+)\}\s*=\s*req\s*\.\s*(body|query|params|headers|cookies|files?)/g;

const SINKS = [
  { kind: 'command', cwe: 'CWE-78', re: /\b(?:child_process\.)?(?:exec|execSync|spawn|spawnSync)\s*\(/ },
  { kind: 'eval', cwe: 'CWE-94', re: /\b(?:eval|Function)\s*\(/ },
  { kind: 'nosql', cwe: 'CWE-943', re: /\.(?:find|findOne|findById|updateOne|updateMany|deleteOne|deleteMany|countDocuments|aggregate)\s*\(|\$where/ },
  { kind: 'sql', cwe: 'CWE-89', re: /\.(?:query|execute|raw|exec)\s*\(|\b(?:db|pool|client)\.query\s*\(/ },
  { kind: 'xss', cwe: 'CWE-79', re: /res\.(?:send|write|end)\s*\(|\.innerHTML\s*=|dangerouslySetInnerHTML|res\.render\s*\(/ },
  { kind: 'ssrf', cwe: 'CWE-918', re: /\b(?:fetch|axios(?:\.(?:get|post|put|delete))?|got|superagent|request|http\.get|https\.get)\s*\(/ },
  { kind: 'path-traversal', cwe: 'CWE-22', re: /fs\.(?:readFile|readFileSync|createReadStream|writeFile|writeFileSync)|res\.(?:sendFile|download)\s*\(|path\.(?:join|resolve)\s*\(/ },
  { kind: 'open-redirect', cwe: 'CWE-601', re: /res\.(?:redirect|location)\s*\(/ },
  { kind: 'header-injection', cwe: 'CWE-113', re: /res\.(?:setHeader|header|set)\s*\(/ },
  { kind: 'deserialization', cwe: 'CWE-502', re: /\b(?:yaml\.load|unserialize|nodeSerialize|deserialize)\s*\(/ },
  { kind: 'log-injection', cwe: 'CWE-117', re: /console\.(?:log|error|warn)\s*\(/ },
];

const SANITIZERS = [
  { name: 'parseInt', re: /\bparseInt\s*\(/ },
  { name: 'number-cast', re: /\bNumber\s*\(/ },
  { name: 'zod-validation', re: /\bz\.[\w.]*(?:parse|safeParse)\s*\(|\.safeParse\s*\(/ },
  { name: 'joi-validation', re: /\b(?:Joi|joi)\.[\w.]*validate\s*\(/ },
  { name: 'validator', re: /\bvalidator\.[\w.]+\s*\(/ },
  { name: 'html-escape', re: /\b(?:escapeHtml|escapeHTML|he\.encode|sanitizeHtml|DOMPurify\.sanitize)\s*\(/ },
  { name: 'objectid-cast', re: /\bmongoose\.Types\.ObjectId\s*\(|\bisValidObjectId\s*\(/ },
  { name: 'allowlist', re: /\b(?:allowlist|whitelist|allowedValues|allowedHosts|isAllowed)\b/i },
  { name: 'encode', re: /\bencodeURIComponent\s*\(/ },
  { name: 'parameterized-query', re: /\?\s*(?:,|\))|=\s*\$?\d|\.query\([^)]*,\s*\[/ },
];

const MAX_WINDOW = 55;

export function sourceKindForFinding(finding) {
  const cwe = finding.cwe ?? '';
  if (['CWE-306', 'CWE-862', 'CWE-639', 'CWE-269', 'CWE-307'].includes(cwe)) return 'auth';
  if (['CWE-798', 'CWE-522', 'CWE-200', 'CWE-16', 'CWE-1004', 'CWE-942'].includes(cwe)) return 'config';
  if (['CWE-1104', 'CWE-829'].includes(cwe)) return 'dependency';
  return 'code';
}

export function numberedWindow(content, lineStart, radius = 22) {
  if (!content) return { text: '', from: 1, to: 0 };
  const lines = content.split(/\r?\n/);
  const center = Math.max(1, lineStart ?? 1);
  const from = Math.max(1, center - radius);
  const to = Math.min(lines.length, center + radius);
  const text = lines
    .slice(from - 1, to)
    .map((line, index) => `${String(from + index).padStart(5, ' ')} | ${line}`)
    .join('\n');
  return { text: text.slice(0, 9000), from, to, total: lines.length };
}

function taintedVariables(code) {
  const names = new Set();
  for (const match of code.matchAll(ASSIGN_RE)) names.add(match[1]);
  for (const match of code.matchAll(DESTRUCTURE_RE)) {
    for (const part of match[1].split(',')) {
      const name = part.split(/[:=]/)[0].trim();
      if (/^[A-Za-z_$][\w$]*$/.test(name)) names.add(name);
    }
  }
  return names;
}

function lineOf(content, index) {
  return content.slice(0, index).split('\n').length;
}

function usesTaint(text, tainted) {
  if (/\breq\s*(?:\.|\[)/.test(text)) return true;
  for (const name of tainted) {
    if (new RegExp(`\\b${name.replace(/[$]/g, '\\$')}\\b`).test(text)) return true;
  }
  return false;
}

export function findRouteForFinding(attackSurface, file, line) {
  const routes = attackSurface?.routes ?? [];
  return (
    routes
      .filter((route) => route.file === file)
      .filter((route) => {
        if (!line || !route.lineStart) return false;
        return line >= route.lineStart - 2 && line <= (route.lineEnd ?? route.lineStart) + 40;
      })
      // Prefer the route whose declaration is closest to the finding so nearby
      // route definitions are not mistaken for one another.
      .map((route) => ({
        route,
        distance: line >= route.lineStart ? line - route.lineStart : route.lineStart - line,
      }))
      .sort((a, b) => a.distance - b.distance || (b.route.lineStart ?? 0) - (a.route.lineStart ?? 0))
      .map((entry) => entry.route)[0] ?? null
  );
}

/**
 * Trace input sources to dangerous sinks in the code around a finding.
 * Returns a grounded trace for the verifier and reporter.
 */
export function analyzeTaint({ content, finding, route = null, file = finding?.file }) {
  const lines = String(content ?? '').split(/\r?\n/);
  const lineStart = finding?.lineStart ?? 1;
  const radius = sourceKindForFinding(finding) === 'code' ? 26 : 12;
  const window = numberedWindow(content, lineStart, radius);
  const from = window.from;
  const to = Math.min(lines.length, window.to);
  const slice = lines.slice(from - 1, to);
  const offsetText = slice.join('\n');
  const tainted = taintedVariables(content);

  const sources = [];
  for (const match of offsetText.matchAll(SOURCE_RE)) {
    const line = lineOf(offsetText, match.index ?? 0) + from - 1;
    sources.push({ line, kind: match[1] ?? match[2], expression: lines[line - 1]?.trim().slice(0, 240) ?? '' });
  }
  for (const match of slice.join('\n').matchAll(ASSIGN_RE)) {
    const line = lineOf(slice.join('\n'), match.index ?? 0) + from - 1;
    if (!sources.some((source) => source.line === line)) {
      sources.push({ line, kind: match[2], expression: lines[line - 1]?.trim().slice(0, 240) ?? '' });
    }
  }

  const sinks = [];
  for (let index = 0; index < slice.length; index += 1) {
    const lineText = slice[index];
    for (const sink of SINKS) {
      if (!sink.re.test(lineText)) continue;
      const near = [slice[index - 1] ?? '', lineText, slice[index + 1] ?? ''].join(' ');
      if (sink.kind === 'log-injection') continue; // noisy unless explicitly relevant
      sinks.push({
        line: from + index,
        kind: sink.kind,
        cwe: sink.cwe,
        expression: lineText.trim().slice(0, 300),
        directTaint: usesTaint(near, tainted),
      });
      break;
    }
  }

  const sanitizers = [];
  for (let index = 0; index < slice.length; index += 1) {
    for (const sanitizer of SANITIZERS) {
      if (!sanitizer.re.test(slice[index])) continue;
      sanitizers.push({ line: from + index, name: sanitizer.name, expression: slice[index].trim().slice(0, 200) });
      break;
    }
  }

  const targetLine = finding?.lineStart ?? null;
  const relevantSinks = sinks
    .map((sink) => ({ ...sink, distance: targetLine ? Math.abs(sink.line - targetLine) : 0 }))
    .sort((a, b) => a.distance - b.distance);
  const sink = relevantSinks[0] ?? null;
  const closestSource = sources
    .map((source) => ({ ...source, distance: sink ? Math.abs(source.line - sink.line) : 0 }))
    .sort((a, b) => a.distance - b.distance)[0] ?? null;

  const sourceToSink = Boolean(sink?.directTaint && closestSource && closestSource.line <= sink.line + 2);
  const hasSanitizerBetween =
    Boolean(closestSource) &&
    Boolean(sink) &&
    sanitizers.some(
      (sanitizer) =>
        sanitizer.line >= (closestSource?.line ?? 0) &&
        sanitizer.line <= (sink?.line ?? Number.MAX_SAFE_INTEGER),
    );

  let trace = 'No source-to-sink path found in the surrounding code.';
  if (sourceToSink) {
    trace = `req.${closestSource.kind} (line ${closestSource.line}) -> ${sink.kind} sink (line ${sink.line})`;
    if (hasSanitizerBetween) trace += `; sanitizer present: ${sanitizers.map((item) => item.name).join(', ')}`;
  } else if (sink) {
    trace = `Sink (${sink.kind}) at line ${sink.line}, but no direct request-input flow found nearby.`;
  }

  return {
    relevant: sourceKindForFinding(finding) === 'code',
    sources: sources.slice(0, 8),
    sinks: sinks.slice(0, 8),
    sanitizers: sanitizers.slice(0, 8),
    sink,
    closestSource,
    sourceToSink,
    hasSanitizerBetween,
    authCovered: Boolean(route?.auth),
    route,
    window: window.text,
    trace,
  };
}

export function classifySensitiveLine(line) {
  if (/password|passwd|secret|api[_-]?key|token|private[_-]?key/i.test(line)) return 'secret';
  if (/cors|origin/i.test(line)) return 'cors';
  if (/cookie|session/i.test(line)) return 'cookie';
  if (/helmet|content-security|x-frame|strict-transport/i.test(line)) return 'headers';
  return 'config';
}
