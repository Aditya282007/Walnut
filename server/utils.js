import crypto from 'node:crypto';
import path from 'node:path';

export const nowIso = () => new Date().toISOString();

export const shortId = (prefix = '') =>
  `${prefix}${crypto.randomBytes(8).toString('hex')}`;

export function redactSecret(value, keep = 4) {
  const text = String(value ?? '');
  if (!text) return '';
  if (text.length <= keep * 2) return '*'.repeat(Math.max(6, text.length));
  return `${text.slice(0, keep)}${'*'.repeat(Math.min(24, Math.max(8, text.length - keep)))}`;
}

const SECRET_PATTERNS = [
  /(AKIA[0-9A-Z]{16})/g,
  /(gh[pousr]_[A-Za-z0-9]{20,})/g,
  /(sk-[A-Za-z0-9_-]{16,})/g,
  /(xox[baprs]-[A-Za-z0-9-]{10,})/g,
  /(AIza[0-9A-Za-z_-]{30,})/g,
  /(eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,})/g,
  /(-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----[\s\S]*?-----END (?:RSA |EC |OPENSSH )?PRIVATE KEY-----)/g,
];

/** Redact secret-looking values before evidence is persisted, logged or rendered. */
export function redactEvidence(text) {
  let output = String(text ?? '');
  for (const pattern of SECRET_PATTERNS) {
    output = output.replace(pattern, (match) => redactSecret(match));
  }
  output = output.replace(
    /((?:password|passwd|pwd|secret|api[_-]?key|apikey|token|access[_-]?key|private[_-]?key|client[_-]?secret)\s*[:=]\s*['"`])([^'"`\s]{6,})(['"`])/gi,
    (_match, before, secret, after) => `${before}${redactSecret(secret)}${after}`,
  );
  output = output.replace(
    /^([A-Z0-9_]{2,}(?:KEY|SECRET|TOKEN|PASSWORD|PASS|PWD)[A-Z0-9_]*)=(.{4,})$/gim,
    (_match, key, value) => `${key}=${redactSecret(value)}`,
  );
  output = output.replace(
    /((?:secret|jwt[_-]?secret|session[_-]?secret|api[_-]?key|private[_-]?key)\s*:\s*[^,\n]{0,120}\|\|\s*['"`])([^'"`\s]{6,})(['"`])/gi,
    (_match, before, secret, after) => `${before}${redactSecret(secret)}${after}`,
  );
  output = output.replace(
    /((?:jwt\.(?:sign|verify)|bcrypt\.(?:hash|hashSync|compare))\s*\([^,)]{0,200},\s*['"`])([^'"`\s]{6,})(['"`])/gi,
    (_match, before, secret, after) => `${before}${redactSecret(secret)}${after}`,
  );
  output = output.replace(
    /((?:MONGO(?:_DB)?_URI|DATABASE_URL|REDIS_URL|POSTGRES_URL)=)(\S{6,})/gi,
    (_match, key, value) => `${key}${redactSecret(value)}`,
  );
  return output;
}

export function isWithin(parent, child) {
  const relative = path.relative(parent, child);
  return relative === '' || (!relative.startsWith('..') && !path.isAbsolute(relative));
}

export function safeJsonParse(text, fallback = null) {
  try {
    return JSON.parse(text);
  } catch {
    return fallback;
  }
}

export function truncate(text, max) {
  const value = String(text ?? '');
  if (value.length <= max) return value;
  return `${value.slice(0, Math.max(0, max - 24))}\n... [truncated] ...`;
}

export function stripAnsi(text) {
  // eslint-disable-next-line no-control-regex
  return String(text ?? '').replace(/\u001b\[[0-9;]*m/g, '');
}

export function safeError(error) {
  const message = stripAnsi(error?.message ?? String(error ?? 'Unknown error'));
  return message.replace(/(?:token|secret|password|key)=[^\s&]+/gi, '$1=***').slice(0, 500);
}

export function relativePosix(root, absolute) {
  return path.relative(root, absolute).split(path.sep).join('/');
}

/**
 * Test, fixture, example and docs paths. Scanned repositories often contain
 * intentionally vulnerable fixtures; findings there are not production risk.
 */
export const TEST_PATH_RE =
  /(?:^|\/)(?:tests?|__tests__|specs?|__mocks__|mocks?|fixtures?|e2e|cypress|playwright|test-?utils|testdata|examples?|samples?|docs?)(?:\/|$)|\.(?:test|spec|e2e|example)\.[cm]?[jt]sx?$/i;

export const isTestPath = (file) => TEST_PATH_RE.test(String(file ?? '').replace(/\\/g, '/'));

export function escapeMarkdownInline(value) {
  return String(value ?? '').replace(/`/g, '\\`').replace(/\r?\n/g, ' ');
}
