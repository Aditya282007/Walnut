import express from 'express';
import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { ZodError } from 'zod';
import { config, isLoopback } from './config.js';
import { storage } from './storage.js';
import { recoverInterruptedScans } from './jobs/queue.js';
import { scansRouter } from './routes/scans.js';
import { healthRouter } from './routes/health.js';
import { safeError } from './utils.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const clientDist = path.resolve(__dirname, '..', 'client', 'dist');

if (!isLoopback(config.host)) {
  console.error(`[server] Refusing to bind to non-loopback host "${config.host}". Set HOST=127.0.0.1.`);
  process.exit(1);
}

const app = express();
app.disable('x-powered-by');
app.set('trust proxy', false);

const allowedOrigins = new Set([
  ...config.corsOrigins,
  `http://127.0.0.1:${config.port}`,
  `http://localhost:${config.port}`,
]);

app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
  res.setHeader(
    'Content-Security-Policy',
    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
  );
  res.setHeader('Cross-Origin-Opener-Policy', 'same-origin');

  const origin = req.headers.origin;
  if (origin) {
    if (!allowedOrigins.has(origin)) {
      return res.status(403).json({ error: 'Origin not allowed' });
    }
    res.setHeader('Access-Control-Allow-Origin', origin);
    res.setHeader('Vary', 'Origin');
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
    res.setHeader('Access-Control-Max-Age', '600');
  }
  if (req.method === 'OPTIONS') return res.status(204).end();
  return next();
});

app.use(express.json({ limit: '100kb', strict: true }));
app.use('/api', healthRouter);
app.use('/api', scansRouter);

app.use('/api', (req, res) => {
  res.status(404).json({ error: 'API route not found' });
});

// Serve the built SPA when it exists. Dev uses the Vite server on :5173.
app.use(express.static(clientDist, { index: false, maxAge: '1h', fallthrough: true }));
app.get('*', async (req, res, next) => {
  if (req.path.startsWith('/api')) return next();
  try {
    await fs.access(path.join(clientDist, 'index.html'));
    res.setHeader('Cache-Control', 'no-cache');
    return res.sendFile(path.join(clientDist, 'index.html'));
  } catch {
    return res
      .status(200)
      .type('text/plain')
      .send('AI Security Auditor API is running. Start the UI with: npm run dev\nOr build it with: npm run build');
  }
});

app.use((error, req, res, next) => {
  if (res.headersSent) return next(error);
  if (error instanceof ZodError) {
    return res.status(400).json({
      error: 'Invalid input',
      issues: error.issues.map((issue) => ({ path: issue.path.join('.'), message: issue.message })),
    });
  }
  if (error.name === 'MulterError') {
    const status = error.code === 'LIMIT_FILE_SIZE' ? 413 : 400;
    const message = error.code === 'LIMIT_FILE_SIZE'
      ? `ZIP exceeds the ${Math.round(config.limits.maxZipBytes / 1024 / 1024)} MB upload limit`
      : error.message;
    return res.status(status).json({ error: message });
  }
  if (error.status && Number.isInteger(error.status)) {
    return res.status(error.status).json({ error: error.message });
  }
  if (/JSON|entity\.parse|Unexpected token/i.test(error.message ?? '')) {
    return res.status(400).json({ error: 'Invalid JSON body' });
  }
  console.error(`[api] ${req.method} ${req.path} failed: ${safeError(error)}`);
  return res.status(500).json({ error: 'Internal server error' });
});

async function start() {
  await storage.init();
  const recovered = await recoverInterruptedScans();
  if (recovered > 0) console.log(`[server] marked ${recovered} interrupted scan(s) as failed`);

  const server = app.listen(config.port, config.host, () => {
    console.log(`[server] AI Security Auditor listening on http://${config.host}:${config.port}`);
    console.log(`[server] LLM model: ${config.llm.model} at ${config.llm.baseUrl}`);
    console.log(`[server] data directory: ${config.dataDir}`);
  });
  server.requestTimeout = 0;

  const shutdown = () => {
    console.log('[server] shutting down');
    server.close(() => process.exit(0));
    setTimeout(() => process.exit(0), 3000).unref();
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}

start().catch((error) => {
  console.error(`[server] startup failed: ${safeError(error)}`);
  process.exit(1);
});
