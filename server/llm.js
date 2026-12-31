import { config } from './config.js';
import { safeError } from './utils.js';
import { getCachedResponse, setCachedResponse, getCacheStats } from './llm-cache.js';

export class LlmUnavailableError extends Error {
  constructor(message = 'Ollama is not available') {
    super(message);
    this.name = 'LlmUnavailableError';
  }
}

export class LlmValidationError extends Error {
  constructor(message, issues = []) {
    super(message);
    this.name = 'LlmValidationError';
    this.issues = issues;
  }
}

let availability = { checkedAt: 0, ok: false, models: [], modelPresent: false, error: null };
let running = 0;
const waiters = [];

async function acquire() {
  if (running < config.llm.concurrency) {
    running += 1;
    return;
  }
  await new Promise((resolve) => waiters.push(resolve));
  running += 1;
}

function release() {
  running = Math.max(0, running - 1);
  const next = waiters.shift();
  if (next) next();
}

export async function llmStatus({ force = false } = {}) {
  const now = Date.now();
  if (!force && now - availability.checkedAt < 10_000) return availability;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 3500);
  try {
    const response = await fetch(`${config.llm.baseUrl}/api/tags`, { signal: controller.signal });
    if (!response.ok) throw new Error(`Ollama returned HTTP ${response.status}`);
    const body = await response.json();
    const models = (body.models ?? []).map((model) => model.name);
    const wanted = config.llm.model;
    const modelPresent = models.some(
      (name) => name === wanted || name.startsWith(`${wanted}:`) || wanted.startsWith(`${name}:`),
    );
    availability = {
      checkedAt: now,
      ok: true,
      models,
      model: wanted,
      modelPresent,
      error: modelPresent ? null : `Model ${wanted} is not pulled`,
    };
  } catch (error) {
    availability = {
      checkedAt: now,
      ok: false,
      models: [],
      model: config.llm.model,
      modelPresent: false,
      error: safeError(error),
    };
  } finally {
    clearTimeout(timer);
  }
  return availability;
}

export async function requireLlm() {
  const status = await llmStatus();
  if (!status.ok) throw new LlmUnavailableError(status.error ?? 'Ollama is not reachable');
  if (!status.modelPresent) {
    throw new LlmUnavailableError(
      `Ollama is running but ${config.llm.model} is not installed (run: ollama pull ${config.llm.model})`,
    );
  }
  return status;
}

function extractJson(text) {
  let value = String(text ?? '').trim();
  value = value.replace(/^```(?:json)?\s*/i, '').replace(/\s*```$/i, '').trim();

  const tryParse = (input) => {
    try {
      return { ok: true, value: JSON.parse(input) };
    } catch {
      return { ok: false };
    }
  };

  const direct = tryParse(value);
  if (direct.ok) return direct;

  // Scan for the first balanced JSON object/array, ignoring braces in strings.
  const start = value.search(/[[{]/);
  if (start === -1) return { ok: false };
  const opener = value[start];
  const closer = opener === '{' ? '}' : ']';
  let depth = 0;
  let inString = false;
  let escaped = false;
  for (let index = start; index < value.length; index += 1) {
    const char = value[index];
    if (inString) {
      if (escaped) escaped = false;
      else if (char === '\\') escaped = true;
      else if (char === '"') inString = false;
      continue;
    }
    if (char === '"') inString = true;
    else if (char === opener) depth += 1;
    else if (char === closer) {
      depth -= 1;
      if (depth === 0) {
        const candidate = value.slice(start, index + 1);
        const parsed = tryParse(candidate);
        if (parsed.ok) return parsed;
        const repaired = tryParse(candidate.replace(/,\s*([}\]])/g, '$1'));
        if (repaired.ok) return repaired;
        break;
      }
    }
  }
  return { ok: false };
}

function summarizeIssues(error) {
  return (error.issues ?? [])
    .slice(0, 8)
    .map((issue) => `${issue.path.join('.') || '(root)'}: ${issue.message}`)
    .join('; ');
}

/**
 * Single Ollama wrapper used by every agent. Requests structured JSON and
 * validates it with Zod. Retries once with the validation error on invalid
 * output. Never logs prompts or repository contents.
 */
export async function generateJson({
  label,
  system,
  prompt,
  schema,
  retries = 1,
  timeoutMs = config.llm.timeoutMs,
  temperature = 0.1,
  numPredict = 1800,
  model, // tiered model override; falls back to config.llm.model
  keepAlive = config.llm.keepAlive,
  fileContent, // for cache key: file content whose hash is part of the cache key
  useCache = false, // when true, check cache before calling Ollama
}) {
  // Cache lookup: skip Ollama entirely when we have a cached validated response.
  if (useCache && fileContent !== undefined) {
    const cached = await getCachedResponse(system, prompt, fileContent);
    if (cached) {
      console.log(`[llm] ${label} cache hit (skipping Ollama call)`);
      return cached;
    }
  }

  await requireLlm();
  await acquire();
  const started = Date.now();
  try {
    let lastError = null;
    for (let attempt = 0; attempt <= retries; attempt += 1) {
      const attemptPrompt =
        attempt === 0
          ? prompt
          : `${prompt}\n\nYour previous response was invalid: ${lastError?.message ?? 'invalid output'}.\nReturn ONLY valid JSON matching the requested shape. No markdown, no comments.`;

      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), timeoutMs);
      let content = '';
      try {
        const response = await fetch(`${config.llm.baseUrl}/api/chat`, {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          signal: controller.signal,
          body: JSON.stringify({
            model: model ?? config.llm.model,
            stream: false,
            format: 'json',
            keep_alive: keepAlive,
            messages: [
              { role: 'system', content: system },
              { role: 'user', content: attemptPrompt },
            ],
            options: {
              temperature,
              top_p: 0.9,
              num_ctx: config.llm.numCtx,
              num_predict: numPredict,
            },
          }),
        });
        if (!response.ok) {
          const text = await response.text().catch(() => '');
          throw new Error(`Ollama HTTP ${response.status}: ${text.slice(0, 200)}`);
        }
        const body = await response.json();
        content = body.message?.content ?? '';
      } catch (error) {
        if (error.name === 'AbortError') {
          lastError = new Error(`LLM timed out after ${Math.round(timeoutMs / 1000)}s`);
        } else {
          lastError = error;
        }
        console.warn(`[llm] ${label} attempt ${attempt + 1} failed: ${safeError(lastError)}`);
        if (attempt === retries) throw new LlmUnavailableError(safeError(lastError));
        continue;
      } finally {
        clearTimeout(timer);
      }

      const extracted = extractJson(content);
      if (!extracted.ok) {
        lastError = new Error('Response was not parseable JSON');
        console.warn(`[llm] ${label} attempt ${attempt + 1}: invalid JSON (${content.length} chars)`);
        continue;
      }

      const validated = schema.safeParse(extracted.value);
      if (!validated.success) {
        lastError = new LlmValidationError(summarizeIssues(validated.error), validated.error.issues);
        console.warn(`[llm] ${label} attempt ${attempt + 1}: schema error: ${lastError.message}`);
        continue;
      }

      console.log(
        `[llm] ${label} ok in ${Math.round((Date.now() - started) / 1000)}s (attempt ${attempt + 1})`,
      );

      // Store in cache if caching was requested.
      if (useCache && fileContent !== undefined) {
        await setCachedResponse(system, prompt, fileContent, validated.data);
      }

      return validated.data;
    }
    throw new LlmValidationError(`Invalid structured output: ${lastError?.message ?? 'unknown'}`);
  } finally {
    release();
  }
}

export { getCacheStats };
