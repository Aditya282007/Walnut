/**
 * CORE - to be rewritten by hand.
 *
 * Secrets & Config agent: gitleaks findings plus deterministic checks for
 * committed env files, hardcoded credentials, CORS, cookies, headers and
 * debug/TLS misconfiguration.
 */
import path from 'node:path';
import { finalizeFinding } from '../schema.js';
import { isTestPath, redactEvidence } from '../utils.js';
import { askAgentJson, buildFileBundle, compactRoutes, groundDrafts, untrustedBlock } from './shared.js';
import { config } from '../config.js';

export const name = 'Secrets & Config';

const SECRET_KEY = /(?:SECRET|TOKEN|PASSWORD|PASSWD|PWD|API[_-]?KEY|PRIVATE[_-]?KEY|CREDENTIAL|DATABASE_URL|MONGO(?:_DB)?_URI|REDIS_URL|ACCESS[_-]?KEY|CLIENT[_-]?SECRET)/i;
const PLACEHOLDER = /^(?:changeme|change[_-]?me|your[_-]|example|placeholder|dummy|sample|xxx+|todo|replace[_-]?me|<[^>]*>|\$\{[^}]*\}|null|undefined|false|true)$/i;
const KNOWN_SECRET = /(AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{20,}|sk-[A-Za-z0-9_-]{16,}|xox[baprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{30,}|-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----)/;

const lineAt = (content, index) => content.slice(0, index).split('\n').length;

// Blank out comments while preserving offsets and newlines, so matches inside
// commented-out code are not reported as live configuration.
function maskComments(source) {
  const out = source.split('');
  let quote = null;
  for (let position = 0; position < source.length; position += 1) {
    const char = source[position];
    const next = source[position + 1];
    if (quote) {
      if (char === '\\') {
        if (out[position] !== '\n') out[position] = ' ';
        if (position + 1 < source.length && out[position + 1] !== '\n') out[position + 1] = ' ';
        position += 1;
        continue;
      }
      if (char === quote) quote = null;
      continue;
    }
    if (char === '"' || char === "'" || char === '`') {
      quote = char;
      continue;
    }
    if (char === '/' && next === '/') {
      while (position < source.length && source[position] !== '\n') {
        out[position] = ' ';
        position += 1;
      }
      continue;
    }
    if (char === '/' && next === '*') {
      out[position] = ' ';
      out[position + 1] = ' ';
      position += 2;
      while (position < source.length && !(source[position] === '*' && source[position + 1] === '/')) {
        if (source[position] !== '\n') out[position] = ' ';
        position += 1;
      }
      if (position < source.length) {
        out[position] = ' ';
        if (position + 1 < source.length) out[position + 1] = ' ';
        position += 1;
      }
    }
  }
  return out.join('');
}

// Blank out string-literal contents while preserving offsets and newlines.
// Used to confirm that a trigger (res.cookie, origin:, ...) is real code and
// not text inside a string that a test or finding describes.
function maskStrings(source) {
  const out = source.split('');
  let quote = null;
  for (let position = 0; position < source.length; position += 1) {
    const char = source[position];
    if (quote) {
      if (char === '\\') {
        if (out[position] !== '\n') out[position] = ' ';
        if (position + 1 < source.length && out[position + 1] !== '\n') out[position + 1] = ' ';
        position += 1;
        continue;
      }
      if (char === quote) {
        out[position] = ' ';
        quote = null;
        continue;
      }
      if (char !== '\n' && char !== '\r') out[position] = ' ';
      continue;
    }
    if (char === '"' || char === "'" || char === '`') {
      out[position] = ' ';
      quote = char;
    }
  }
  return out.join('');
}

function sourceFiles(index) {
  return index
    .files
    .filter((file) => /\.(?:js|jsx|ts|tsx|mjs|cjs)$/i.test(file.path))
    .filter((file) => !/(?:^|\/)(?:node_modules|dist|build|coverage|vendor)\//i.test(file.path))
    .filter((file) => !isTestPath(file.path))
    .slice(0, 450);
}

function configFiles(index, stack) {
  const preferred = [];
  for (const file of index.files) {
    if (isTestPath(file.path)) continue;
    const base = path.basename(file.path).toLowerCase();
    if (
      /\.env(?:\.|$)/.test(base) ||
      ['package.json', 'dockerfile', '.npmrc', 'docker-compose.yml', 'docker-compose.yaml'].includes(base) ||
      /(?:^|\/)(?:app|server|index|main)\.[jt]s$/.test(file.path) ||
      /(?:^|\/)(?:config|cors|security|session|middleware)\//.test(file.path) ||
      /(?:cors|session|security|config)\.(?:js|ts)$/.test(file.path)
    ) {
      preferred.push(file.path);
    }
  }
  return [...new Set([...preferred, ...(stack.envFiles ?? []), ...(stack.manifests ?? [])])].slice(0, 10);
}

function envFindings(index) {
  const findings = [];
  for (const file of index.files) {
    const base = path.basename(file.path).toLowerCase();
    if (!/^\.env(?:\.(?!example|sample|template)[a-z0-9._-]+)?$/.test(base)) continue;
    if (/\.(?:example|sample|template)$/.test(base)) continue;
    if (isTestPath(file.path)) continue;
    // Read synchronously through the bounded index by deferring to caller; this
    // helper is only invoked with already-read content below.
    findings.push({ file, base });
  }
  return findings;
}

function pushUnique(list, finding, keyFn = (item) => `${item.file}:${item.lineStart}:${item.cwe}`) {
  const key = keyFn(finding);
  if (list.some((item) => keyFn(item) === key)) return;
  list.push(finding);
}

export async function run(context) {
  const { index, stack, attackSurface } = context;
  context.progress({ agent: name, status: 'started', message: 'Reviewing secrets, CORS, cookies, headers and debug settings…' });
  const findings = [];

  // 1. Gitleaks results (already normalized to the shared schema).
  for (const finding of context.scannerFindings.filter((item) => item.source === 'gitleaks')) {
    pushUnique(findings, { ...finding }, (item) => `secret:${item.file}:${item.lineStart}:${item.evidence?.slice(0, 20)}`);
  }

  // 2. Committed .env files.
  for (const entry of envFindings(index)) {
    const content = await index.read(entry.file.path);
    if (!content) continue;
    const lines = content.split(/\r?\n/);
    const secretLines = [];
    let firstLine = null;
    lines.forEach((line, position) => {
      if (/^\s*#/.test(line)) return;
      const match = line.match(/^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.+)\s*$/);
      if (!match) return;
      const [, key, value] = match;
      if (!SECRET_KEY.test(key)) return;
      if (!value || PLACEHOLDER.test(value.replace(/^['"]|['"]$/g, '').trim())) return;
      if (!firstLine) firstLine = position + 1;
      secretLines.push(`${key}=${'*'.repeat(Math.min(24, Math.max(6, value.length)))}`);
    });
    if (secretLines.length === 0) continue;
    pushUnique(
      findings,
      finalizeFinding(
        {
          cwe: 'CWE-798',
          owasp: 'A02:2021',
          severity: 'high',
          confidence: 0.93,
          file: entry.file.path,
          lineStart: firstLine,
          lineEnd: firstLine,
          title: 'Committed .env file contains credentials',
          evidence: secretLines.slice(0, 10).join('\n'),
          explanation:
            'A real environment file is committed to the repository. Secrets remain recoverable from git history even after deletion and are typically exposed to anyone with repo access.',
          exploitScenario:
            'An attacker with repository access reuses the database, API or JWT credentials to access production systems or forge sessions.',
        },
        { source: 'secrets-agent' },
      ),
    );
  }

  // 3. Hardcoded credentials in source.
  let hardcodedCount = 0;
  for (const file of sourceFiles(index)) {
    if (hardcodedCount >= 20) break;
    if (/^\.env/.test(path.basename(file.path).toLowerCase())) continue;
    const content = await index.read(file.path, { maxBytes: 300_000 });
    if (!content) continue;
    const lines = content.split(/\r?\n/);
    const masked = maskComments(content);
    const maskedLines = masked.split(/\r?\n/);
    const codeLines = maskStrings(masked).split(/\r?\n/);
    let perFile = 0;
    for (let position = 0; position < maskedLines.length && perFile < 3; position += 1) {
      const line = maskedLines[position] ?? '';
      if (line.length > 500 || !/\S/.test(line)) continue;
      const known = KNOWN_SECRET.exec(line);
      const assignment = /(?:const|let|var|this\.|[\w.]*)?\b(api[_-]?key|apikey|secret|jwt[_-]?secret|jwtSecret|password|passwd|pwd|token|private[_-]?key|access[_-]?key)\b\s*[:=]\s*['"`]([^'"`]{6,})['"`]/i.exec(line);
      const fallbackSecret = /\b(?:secret|jwt[_-]?secret|session[_-]?secret|api[_-]?key|password|private[_-]?key)\s*:\s*[^,\n]{0,100}\|\|\s*['"`]([^'"`]{6,})['"`]/i.exec(line);
      const cryptoSecret = /\b(?:jwt\.(?:sign|verify)|bcrypt\.(?:hash|hashSync|compare))\s*\([^)]{0,300},\s*['"`]([^'"`]{6,})['"`]/i.exec(line);
      const matches = [known, assignment, fallbackSecret, cryptoSecret].filter(Boolean);
      if (matches.length === 0) continue;
      // Ignore matches that are only text inside a string (for example a test
      // fixture describing a hardcoded key) unless there is real code before it.
      const codeLine = codeLines[position] ?? '';
      if (!matches.some((match) => /\S/.test(codeLine.slice(0, match.index)))) continue;
      const value = known?.[1] ?? assignment?.[2] ?? fallbackSecret?.[1] ?? cryptoSecret?.[1] ?? '';
      if (PLACEHOLDER.test(value)) continue;
      if (known && known[0].includes('-----BEGIN')) {
        // Private key blocks are reported once at their first line.
      }
      hardcodedCount += 1;
      perFile += 1;
      const weakLiteral = /^(?:secret|password|token|admin|123456|password123)$/i.test(value);
      pushUnique(
        findings,
        finalizeFinding(
          {
            cwe: 'CWE-798',
            owasp: 'A07:2021',
            severity: weakLiteral ? 'medium' : 'high',
            confidence: known ? 0.95 : fallbackSecret || cryptoSecret ? 0.82 : 0.65,
            file: file.path,
            lineStart: position + 1,
            lineEnd: position + 1,
            title: known ? 'Hardcoded provider credential' : 'Hardcoded secret in source',
            evidence: redactEvidence((lines[position] ?? '').trim().slice(0, 300)),
            explanation:
              'A credential-like literal is embedded in source code. This value is visible to everyone with repository access and is retained in git history.',
            exploitScenario:
              'An attacker reuses the embedded credential to impersonate the application or access a connected service. Rotate the secret and load it from the environment.',
          },
          { source: 'secrets-agent' },
        ),
      );
    }
  }

  // 4. Config checks.
  const configFindings = [];
  const filesToCheck = sourceFiles(index).slice(0, 120);
  let helmetSeen = false;
  let cookieFindings = 0;
  for (const file of filesToCheck) {
    const content = await index.read(file.path, { maxBytes: 300_000 });
    if (!content) continue;
    const masked = maskComments(content);
    const codeMask = maskStrings(masked);
    const isCodeAt = (index) => /\S/.test(codeMask.charAt(index));
    const manualHeaders =
      /\bContent-Security-Policy\b/.test(masked) && /\bX-Content-Type-Options\b/.test(masked);
    if (/\bhelmet\s*\(/.test(codeMask) || manualHeaders) helmetSeen = true;

    // CORS wildcard / reflection
    const corsRe = /(?:origin\s*:\s*(['"])(\*)\1|origin\s*:\s*true|Access-Control-Allow-Origin['"]\s*,\s*['"]\*['"])/gi;
    for (const match of masked.matchAll(corsRe)) {
      const headerCall = /\b(?:setHeader|header)\s*\(\s*$/.test(
        codeMask.slice(Math.max(0, match.index - 40), match.index),
      );
      if (!isCodeAt(match.index) && !headerCall) continue;
      const around = masked.slice(Math.max(0, match.index - 200), match.index + 300);
      const withCredentials = /credentials\s*:\s*true/i.test(around);
      const line = lineAt(content, match.index);
      pushUnique(
        configFindings,
        finalizeFinding(
          {
            cwe: 'CWE-942',
            owasp: 'A05:2021',
            severity: withCredentials ? 'high' : 'medium',
            confidence: 0.88,
            file: file.path,
            lineStart: line,
            lineEnd: line,
            title: 'Permissive CORS policy allows any origin',
            evidence: linesAt(content, line, 2),
            explanation:
              'The CORS policy accepts requests from any origin. If cookie or bearer authentication is used, a malicious website can make authenticated cross-origin requests and read the response.',
            exploitScenario:
              'A victim visits an attacker page that calls the API with the victim’s cookies. The wildcard policy permits reading the response, exposing account data.',
          },
          { source: 'secrets-agent' },
        ),
      );
    }

    const reflectRe = /origin\s*:\s*(?:function|\([^)]*\)\s*=>)[\s\S]{0,180}?(?:callback\s*\(\s*null\s*,\s*true|return\s+true)/i;
    const reflect = reflectRe.exec(masked);
    if (reflect && isCodeAt(reflect.index)) {
      const line = lineAt(content, reflect.index);
      pushUnique(
        configFindings,
        finalizeFinding(
          {
            cwe: 'CWE-942',
            owasp: 'A05:2021',
            severity: 'high',
            confidence: 0.86,
            file: file.path,
            lineStart: line,
            lineEnd: line,
            title: 'CORS reflects every request origin',
            evidence: linesAt(content, line, 4),
            explanation:
              'The origin callback accepts every origin. With credentialed requests this bypasses the same-origin boundary.',
            exploitScenario:
              'An attacker hosts a page that issues credentialed requests to the API and reads sensitive responses because their origin is reflected and allowed.',
          },
          { source: 'secrets-agent' },
        ),
      );
    }

    // Session cookie flags
    const cookieConfig = /cookie\s*:\s*\{([\s\S]{0,300}?)\}/i.exec(masked);
    if (cookieConfig && isCodeAt(cookieConfig.index) && cookieFindings < 4) {
      const block = cookieConfig[1];
      const missing = ['httpOnly', 'secure', 'sameSite'].filter((flag) => !new RegExp(flag, 'i').test(block));
      if (missing.length > 0) {
        cookieFindings += 1;
        const line = lineAt(content, cookieConfig.index);
        pushUnique(
          configFindings,
          finalizeFinding(
            {
              cwe: 'CWE-1004',
              owasp: 'A05:2021',
              severity: missing.includes('httpOnly') ? 'medium' : 'low',
              confidence: 0.72,
              file: file.path,
              lineStart: line,
              lineEnd: line + 5,
              title: `Session cookie missing ${missing.join(', ')}`,
              evidence: linesAt(content, line, 6),
              explanation: `The session cookie configuration is missing: ${missing.join(', ')}. This weakens protection against script access, network interception or CSRF.`,
              exploitScenario:
                'An XSS or network attacker can steal or replay the session cookie and impersonate the victim.',
            },
            { source: 'secrets-agent' },
          ),
        );
      }
    }

    const resCookie = /res\.cookie\s*\([^)]*\)/g;
    for (const match of masked.matchAll(resCookie)) {
      if (!isCodeAt(match.index)) continue;
      if (cookieFindings >= 8) break;
      if (/httpOnly\s*:\s*true/i.test(match[0])) continue;
      cookieFindings += 1;
      const line = lineAt(content, match.index);
      pushUnique(
        configFindings,
        finalizeFinding(
          {
            cwe: 'CWE-1004',
            owasp: 'A05:2021',
            severity: 'low',
            confidence: 0.62,
            file: file.path,
            lineStart: line,
            lineEnd: line,
            title: 'Cookie set without HttpOnly',
            evidence: linesAt(content, line, 1),
            explanation: 'res.cookie() is called without httpOnly:true, so JavaScript can read the cookie.',
            exploitScenario: 'Any XSS flaw becomes session theft because document.cookie exposes the token.',
          },
          { source: 'secrets-agent' },
        ),
      );
    }

    // Frontend secrets: VITE_ / NEXT_PUBLIC_ variables holding real secrets.
    // These variables are inlined into the client bundle and visible to anyone.
    const frontendEnvRe = /(?:import\.meta\.env\.(VITE_[A-Z_]+)|process\.env\.(VITE_[A-Z_]+)|(?:^|[^=])([A-Z_]*VITE_[A-Z_]*|[A-Z_]*NEXT_PUBLIC_[A-Z_]*)\s*[:=])/i;
    const secretValueRe = /(sk_|pk_live|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,}|xoxb-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{30,}|-----BEGIN|["']?(?:secret|token|api[_-]?key|password)["']?\s*[:=])/i;
    const secretNameRe = /(?:SECRET|TOKEN|API[_-]?KEY|PRIVATE_KEY|PASSWORD)/i;
    // Only frontend component files (.jsx/.tsx) can expose secrets to the client bundle.
    const frontendFileRe = /\.(?:jsx|tsx)$/i;
    for (const file of sourceFiles(index)) {
      if (!frontendFileRe.test(file.path)) continue;
      const content = await index.read(file.path, { maxBytes: 300_000 });
      if (!content) continue;
      const masked = maskComments(content);
      const lines = masked.split(/\r?\n/);
      for (let position = 0; position < lines.length; position += 1) {
        const line = lines[position];
        if (!frontendEnvRe.test(line)) continue;
        // Skip obvious placeholders.
        const trimmed = line.trim();
        if (/^(?:changeme|your|example|placeholder|dummy|xxx+|<[^>]+>|\$\{[^}]*\})$/i.test(trimmed)) continue;
        // Skip lines where the assigned value is obviously a placeholder.
        if (/=.*['"](?:changeme|your|example|placeholder|dummy|xxx+|test[_-]?key|fake[_-]?key|sample)[^"']*['"]/i.test(trimmed)) continue;
        // Flag when the variable name itself suggests a secret, or when a
        // secret-like value is assigned.
        if (!secretNameRe.test(line) && !secretValueRe.test(line)) continue;
        const lineStart = position + 1;
        pushUnique(
          configFindings,
          finalizeFinding(
            {
              cwe: 'CWE-798',
              owasp: 'A07:2021',
              severity: 'high',
              confidence: 0.85,
              file: file.path,
              lineStart,
              lineEnd: lineStart,
              title: 'Frontend secret exposed in client bundle',
              evidence: linesAt(content, lineStart, 1),
              explanation:
                'A VITE_ or NEXT_PUBLIC_ variable holds a secret (API key, token, private key). These variables are inlined into the browser bundle and are visible to anyone who loads the page.',
              exploitScenario:
                'An attacker views the page source or bundle and extracts the secret, then uses it to call the associated service with the application’s privileges.',
            },
            { source: 'secrets-agent' },
          ),
        );
      }
    }
    const stackRe = /(?:res\.(?:send|json|status\([^)]*\)\.send)\s*\([^;]{0,200}(?:err|error)\.stack|stack\s*:\s*(?:err|error)\.stack)/i;
    const stackMatch = stackRe.exec(masked);
    if (stackMatch && isCodeAt(stackMatch.index)) {
      const line = lineAt(content, stackMatch.index);
      pushUnique(
        configFindings,
        finalizeFinding(
          {
            cwe: 'CWE-209',
            owasp: 'A05:2021',
            severity: 'medium',
            confidence: 0.8,
            file: file.path,
            lineStart: line,
            lineEnd: line,
            title: 'Stack traces exposed to clients',
            evidence: linesAt(content, line, 3),
            explanation: 'Error details (stack trace) are returned to the client, disclosing file paths, library versions and internals.',
            exploitScenario: 'An attacker sends malformed requests to map the codebase and identify exploitable dependencies.',
          },
          { source: 'secrets-agent' },
        ),
      );
    }

    for (const pattern of [
      { re: /rejectUnauthorized\s*:\s*false/i, title: 'TLS certificate verification disabled', severity: 'high', cwe: 'CWE-295', owasp: 'A02:2021' },
      { re: /NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['"]?0/i, title: 'TLS verification globally disabled', severity: 'high', cwe: 'CWE-295', owasp: 'A02:2021' },
      { re: /ignoreExpiration\s*:\s*true/i, title: 'JWT expiry verification disabled', severity: 'medium', cwe: 'CWE-613', owasp: 'A07:2021' },
      { re: /algorithms?\s*:\s*\[\s*['"]none['"]\s*\]/i, title: 'JWT "none" algorithm accepted', severity: 'critical', cwe: 'CWE-347', owasp: 'A02:2021' },
    ]) {
      const match = pattern.re.exec(masked);
      if (!match || !isCodeAt(match.index)) continue;
      const line = lineAt(content, match.index);
      pushUnique(
        configFindings,
        finalizeFinding(
          {
            cwe: pattern.cwe,
            owasp: pattern.owasp,
            severity: pattern.severity,
            confidence: 0.85,
            file: file.path,
            lineStart: line,
            lineEnd: line,
            title: pattern.title,
            evidence: linesAt(content, line, 2),
            explanation: `${pattern.title}. This removes a critical security guarantee.`,
            exploitScenario: 'An attacker intercepts or forges tokens/traffic because the corresponding verification is disabled.',
          },
          { source: 'secrets-agent' },
        ),
      );
    }
  }

  if (!helmetSeen && !(stack.securityPackages ?? []).includes('helmet')) {
    const appFile = attackSurface.routeFiles.find((file) => /(?:^|\/)(?:app|server|index)\.[jt]s$/.test(file)) ?? attackSurface.routeFiles[0];
    if (appFile) {
      const content = await index.read(appFile);
      const match = content ? /express\s*\(\s*\)/.exec(maskComments(content)) : null;
      const line = match && content ? lineAt(content, match.index) : 1;
      pushUnique(
        configFindings,
        finalizeFinding(
          {
            cwe: 'CWE-693',
            owasp: 'A05:2021',
            severity: 'low',
            confidence: 0.8,
            file: appFile,
            lineStart: line,
            lineEnd: line,
            title: 'No security headers middleware (helmet)',
            evidence: content ? linesAt(content, line, 2) : 'express()',
            explanation:
              'The app does not use helmet or equivalent security headers (CSP, HSTS, X-Content-Type-Options, frame protection).',
            exploitScenario:
              'Missing browser protections make clickjacking, MIME sniffing and some XSS payloads easier to exploit.',
          },
          { source: 'secrets-agent' },
        ),
      );
    }
  }

  findings.push(...configFindings);

  // 5. LLM reasoning over config files (never the whole repo).
  const bundle = await buildFileBundle(index, configFiles(index, stack), { maxFiles: 6, maxChars: 11_000 });
  if (bundle) {
    const existing = findings
      .slice(0, 12)
      .map((finding) => `- ${finding.title} @ ${finding.file}:${finding.lineStart}`)
      .join('\n');
    const prompt = `Stack fingerprint: ${JSON.stringify({ frameworks: stack.frameworks, backend: stack.backend, auth: stack.auth, missingControls: stack.missingControls })}.

Routes (untrusted):
${untrustedBlock('route map', compactRoutes(attackSurface, { limit: 25 }))}

Deterministic findings already recorded (do not repeat these):
${existing || '(none)'}

Review the following untrusted configuration/source files for HIGH-SIGNAL secrets and configuration vulnerabilities not already recorded. Focus on: hardcoded credentials, JWT mistakes, session/cookie flags, CORS, debug stack traces, TLS verification, missing security headers only when clearly exploitable. Do not flag example/test placeholders. Return findings JSON.`;
    const response = await askAgentJson(context, {
      label: 'secrets-agent',
      prompt: `${prompt}\n\n${bundle}`,
      numPredict: 1600,
      model: config.llm.reasonModel ?? config.llm.model,
    });
    if (response) {
      const grounded = await groundDrafts(context, response, { source: 'secrets-agent', index });
      for (const finding of grounded) {
        pushUnique(findings, finding, (item) => `${item.file}:${item.lineStart}:${item.cwe}`);
      }
    }
  }

  context.progress({
    agent: name,
    status: 'done',
    message: `${findings.length} candidate secret/config finding(s)`,
    counts: findings.length,
  });
  return findings;
}

function linesAt(content, line, count) {
  const lines = content.split(/\r?\n/);
  return lines.slice(Math.max(0, line - 1), Math.min(lines.length, line - 1 + count)).join('\n').slice(0, 1500);
}
