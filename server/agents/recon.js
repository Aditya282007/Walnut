/**
 * CORE - to be rewritten by hand.
 */
import path from 'node:path';
import { parseRepository } from '../parsers/ast.js';
import { isTestPath } from '../utils.js';

const FRAMEWORK_PACKAGES = {
  express: 'Express',
  next: 'Next.js',
  fastify: 'Fastify',
  koa: 'Koa',
  '@nestjs/core': 'NestJS',
  react: 'React',
  'react-dom': 'React',
  vue: 'Vue',
  svelte: 'Svelte',
  mongoose: 'Mongoose',
  mongodb: 'MongoDB',
  prisma: 'Prisma',
  '@prisma/client': 'Prisma',
  sequelize: 'Sequelize',
  pg: 'PostgreSQL',
  mysql: 'MySQL',
  mysql2: 'MySQL',
  sqlite3: 'SQLite',
  knex: 'Knex',
  jsonwebtoken: 'JWT',
  passport: 'Passport',
  'express-session': 'Express Session',
  bcrypt: 'bcrypt',
  bcryptjs: 'bcrypt',
  zod: 'Zod',
  joi: 'Joi',
  'express-validator': 'express-validator',
  helmet: 'Helmet',
  cors: 'CORS',
  'express-rate-limit': 'Rate limiting',
  csurf: 'CSRF',
  'csrf-csrf': 'CSRF',
  multer: 'Multer',
  axios: 'Axios',
};

export async function detectStack(index, attackSurface) {
  const packageFiles = index.files
    .filter((file) => path.basename(file.path) === 'package.json')
    .filter((file) => !isTestPath(file.path))
    .slice(0, 10);
  const manifests = [];
  for (const file of packageFiles) {
    const pkg = await index.readJson(file.path);
    if (pkg) manifests.push({ file: file.path, pkg });
  }
  const dependencies = {};
  for (const manifest of manifests) {
    for (const section of ['dependencies', 'devDependencies', 'optionalDependencies']) {
      for (const [name, version] of Object.entries(manifest.pkg[section] ?? {})) {
        if (!dependencies[name]) dependencies[name] = String(version);
      }
    }
  }
  const names = Object.keys(dependencies);
  const has = (name) => names.includes(name);
  const used = (...values) => values.find((value) => value);

  const frameworks = [];
  for (const name of names) {
    if (FRAMEWORK_PACKAGES[name] && !frameworks.includes(FRAMEWORK_PACKAGES[name])) {
      frameworks.push(FRAMEWORK_PACKAGES[name]);
    }
  }

  const isTypeScript =
    names.includes('typescript') || index.files.some((file) => !isTestPath(file.path) && ['.ts', '.tsx'].includes(file.ext));
  const isNodeExpress = has('express') || attackSurface.routeFiles.length > 0;

  const lockfiles = index.files
    .filter((file) => /(?:package-lock\.json|yarn\.lock|pnpm-lock\.yaml|bun\.lockb)$/.test(file.path))
    .filter((file) => !isTestPath(file.path))
    .map((file) => file.path);
  const envFiles = index.files
    .filter((file) => /(?:^|\/)\.env(?:\.|$)/.test(file.path) && !/\.(?:example|sample|template)$/.test(file.path))
    .filter((file) => !isTestPath(file.path))
    .map((file) => file.path);

  let hasHelmet = has('helmet');
  if (!hasHelmet) {
    for (const file of index.sourceFiles(80)) {
      if (isTestPath(file.path)) continue;
      const content = await index.read(file.path, { maxBytes: 120_000 });
      if (content && (/\bhelmet\s*\(/.test(content) || (/\bContent-Security-Policy\b/.test(content) && /\bX-Content-Type-Options\b/.test(content)))) {
        hasHelmet = true;
        break;
      }
    }
  }
  const hasRateLimit = has('express-rate-limit') || has('rate-limiter-flexible');
  const hasCsrf = has('csurf') || has('csrf-csrf') || has('csrf');
  const hasValidation = has('zod') || has('joi') || has('express-validator') || has('yup');
  const hasTests = has('jest') || has('vitest') || has('mocha') || has('supertest');

  const missingControls = [];
  if (!hasHelmet) missingControls.push('security headers (helmet)');
  if (!hasRateLimit) missingControls.push('rate limiting');
  if (!hasCsrf) missingControls.push('CSRF protection');
  if (!hasValidation) missingControls.push('input validation library');

  const stack = {
    languages: [isTypeScript ? 'TypeScript' : 'JavaScript'],
    frameworks,
    frontend: has('react') || has('next') ? 'React' : has('vue') ? 'Vue' : has('svelte') ? 'Svelte' : null,
    backend: has('express') ? 'Express' : has('fastify') ? 'Fastify' : has('koa') ? 'Koa' : has('next') ? 'Next.js' : null,
    database: used(has('mongoose') && 'MongoDB (Mongoose)', has('mongodb') && 'MongoDB', has('prisma') && 'Prisma', has('sequelize') && 'Sequelize', has('pg') && 'PostgreSQL', has('mysql2') && 'MySQL', has('sqlite3') && 'SQLite'),
    auth: used(has('passport') && 'Passport', has('jsonwebtoken') && 'JWT', has('express-session') && 'Session cookies', has('bcrypt') && 'bcrypt', has('bcryptjs') && 'bcryptjs'),
    validation: used(has('zod') && 'Zod', has('joi') && 'Joi', has('express-validator') && 'express-validator', has('yup') && 'Yup'),
    securityPackages: names.filter((name) => ['helmet', 'cors', 'express-rate-limit', 'csurf', 'csrf-csrf', 'rate-limiter-flexible'].includes(name)),
    missingControls,
    dependencyCount: names.length,
    dependencies,
    lockfile: lockfiles[0] ?? null,
    packageManager: lockfiles.some((file) => file.includes('pnpm')) ? 'pnpm' : lockfiles.some((file) => file.includes('yarn')) ? 'yarn' : 'npm',
    hasTests,
    hasDocker: index.files.some((file) => /(?:^|\/)(?:Dockerfile|docker-compose\.ya?ml)$/i.test(file.path)),
    envFiles,
    isNodeExpress,
    isReact: has('react') || has('next'),
    expressVersion: dependencies.express ?? null,
    manifests: manifests.map((manifest) => manifest.file),
    routeCount: attackSurface.stats.routes,
    authCoverage: attackSurface.authCoverage,
  };

  const aiSignals = [];
  if (!hasTests) aiSignals.push('no test suite');
  if (!hasValidation) aiSignals.push('no input validation library');
  if (!hasRateLimit) aiSignals.push('no rate limiting');
  if (envFiles.length > 0) aiSignals.push('committed env file');
  stack.vibeCodedSignals = aiSignals;
  return stack;
}

export const name = 'Recon';

/**
 * Deterministic recon. Builds the attack-surface map and fingerprints the
 * stack; returns no findings (its output is the map used by all other agents).
 */
export async function run(context) {
  context.progress({ agent: name, status: 'started', message: 'Parsing Express routes, middleware and data models…' });
  let attackSurface;
  try {
    attackSurface = await parseRepository(context.index, {
      maxFiles: 700,
      includeTests: context.includeTests === true,
    });
  } catch (error) {
    context.progress({ agent: name, status: 'error', message: `AST parsing failed: ${error.message}` });
    attackSurface = {
      routes: [],
      models: [],
      routeFiles: [],
      parseErrors: [{ file: '(repo)', error: error.message }],
      stats: { routes: 0, protectedRoutes: 0, unprotectedRoutes: 0, sensitiveUnprotected: 0, adminRoutes: 0, unprotectedAdminRoutes: 0, models: 0 },
      authCoverage: 0,
    };
  }
  const stack = await detectStack(context.index, attackSurface);
  context.attackSurface = attackSurface;
  context.stack = stack;

  const summary = {
    ...attackSurface.stats,
    authCoverage: attackSurface.authCoverage,
    parseErrors: attackSurface.parseErrors.length,
    parsedFiles: attackSurface.parsedFileCount,
    frameworks: stack.frameworks,
    backend: stack.backend,
    database: stack.database,
    routeFiles: attackSurface.routeFiles.slice(0, 80),
    sampleRoutes: attackSurface.routes.slice(0, 80).map((route) => ({
      method: route.method,
      path: route.fullPath,
      file: route.file,
      line: route.lineStart,
      auth: route.auth,
      sources: route.sources,
      sensitive: route.sensitive,
    })),
    models: attackSurface.models.slice(0, 40),
  };
  context.scanPatch({ stack, attackSurfaceSummary: summary });
  await context.saveRaw('recon.json', summary);
  if (!context.hasLlm) {
    context.progress({ agent: name, status: 'warning', message: 'Ollama model not available; audit will use deterministic analysis only' });
  }

  context.progress({
    agent: name,
    status: 'done',
    message: `${attackSurface.stats.routes} routes (${attackSurface.stats.unprotectedRoutes} without detected auth), ${attackSurface.models.length} models, ${attackSurface.stats.unprotectedAdminRoutes} unprotected admin route(s)`,
    counts: attackSurface.stats.routes,
  });
  return [];
}
