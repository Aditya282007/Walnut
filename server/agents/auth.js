/**
 * CORE - to be rewritten by hand.
 *
 * Auth & Access Control agent. Deterministic route/middleware analysis plus
 * focused LLM reasoning over handlers. Finds missing auth, open admin routes,
 * IDOR, mass-assignment privilege escalation and missing rate limiting.
 */
import { finalizeFinding } from '../schema.js';
import { redactEvidence } from '../utils.js';
import { askAgentJson, buildFileBundle, compactRoutes, groundDrafts, untrustedBlock } from './shared.js';
import { config } from '../config.js';

export const name = 'Auth & Access Control';

async function evidenceLines(index, file, lineStart, count = 8) {
  if (!lineStart) return '';
  const text = await index.readLines(file, lineStart, lineStart + count - 1);
  return redactEvidence(text ?? '').slice(0, 1600);
}

function routeCode(route) {
  return `${route.snippet ?? ''}\n${route.handlerCode ?? ''}`
    .replace(/\/\*[\s\S]*?\*\//g, ' ')
    .replace(/(^|[^:])\/\/.*$/gm, '$1');
}

function findingKeyPrefix(finding) {
  return `${finding.file}:${finding.lineStart}:${finding.cwe}`;
}

export async function run(context) {
  const { index, attackSurface, stack } = context;
  context.progress({ agent: name, status: 'started', message: 'Checking authentication coverage and authorization logic…' });
  const findings = [];
  const add = (finding, key = findingKeyPrefix(finding)) => {
    if (findings.some((existing) => findingKeyPrefix(existing) === key)) return;
    findings.push(finding);
  };

  const routes = attackSurface.routes ?? [];
  const adminProtected = routes.filter((route) => /admin/i.test(route.fullPath) && route.auth);

  // 1. Missing authentication on sensitive routes.
  let missingAuthCount = 0;
  for (const route of routes) {
    if (missingAuthCount >= 16) break;
    if (route.auth || route.isPublic) continue;
    if (!route.sensitive) continue;
    const admin = /admin|internal|manage/i.test(route.fullPath);
    const mutating = !['GET', 'HEAD', 'OPTIONS'].includes(route.method);
    if (!admin && !mutating && !route.sources.length) continue;
    missingAuthCount += 1;
    const severity = admin ? 'critical' : mutating ? 'high' : 'medium';
    const evidence = await evidenceLines(index, route.file, route.lineStart, 7);
    if (!evidence) continue;
    add(
      finalizeFinding(
        {
          cwe: 'CWE-306',
          owasp: 'A01:2021',
          severity,
          confidence: route.mounted === false ? 0.58 : admin ? 0.8 : 0.7,
          file: route.file,
          lineStart: route.lineStart,
          lineEnd: route.lineEnd,
          title: admin
            ? `Admin endpoint without authentication: ${route.method} ${route.fullPath}`
            : `Sensitive route without authentication: ${route.method} ${route.fullPath}`,
          evidence,
          explanation: `The route ${route.method} ${route.fullPath} has no detected authentication or authorization middleware. Detected middleware: ${route.middleware.join(', ') || 'none'}. Handler: ${route.handler}. Inputs: ${route.sources.join(', ') || 'none'}.`,
          exploitScenario: admin
            ? `An unauthenticated attacker calls ${route.method} ${route.fullPath} directly and performs administrative actions or reads protected data.`
            : `An unauthenticated attacker calls ${route.method} ${route.fullPath} and reaches a sensitive operation or private record without a session.`,
          fix: `Add an authentication middleware (for example requireAuth) to ${route.method} ${route.fullPath} and enforce authorization for the specific resource.`,
        },
        { source: 'auth-agent' },
      ),
    );
  }

  // 2. Admin route path with no protection, even if not marked sensitive.
  for (const route of routes.filter((item) => /admin/i.test(item.fullPath) && !item.auth && !item.isPublic).slice(0, 6)) {
    if (findings.some((finding) => finding.file === route.file && finding.lineStart === route.lineStart && finding.cwe === 'CWE-306')) continue;
    const evidence = await evidenceLines(index, route.file, route.lineStart, 6);
    if (!evidence) continue;
    add(
      finalizeFinding(
        {
          cwe: 'CWE-306',
          owasp: 'A01:2021',
          severity: 'critical',
          confidence: 0.78,
          file: route.file,
          lineStart: route.lineStart,
          lineEnd: route.lineEnd,
          title: `Unprotected admin route: ${route.method} ${route.fullPath}`,
          evidence,
          explanation: `Administrative route ${route.method} ${route.fullPath} is reachable without auth middleware.`,
          exploitScenario: 'An attacker enumerates /admin endpoints and gains administrative capabilities without logging in.',
        },
        { source: 'auth-agent' },
      ),
    );
  }

  // 3. Open registration that accepts a role / admin flag.
  for (const route of routes.filter((item) => /(?:register|signup|sign-up|create-account)/i.test(item.fullPath)).slice(0, 5)) {
    const code = routeCode(route);
    const privilegeInput = /\b(?:role|isAdmin|admin|is_admin)\b\s*[:=]\s*[^;\n]*req\.body/i.test(code) ||
      /(?:User|Account|Admin)\.create\s*\(\s*req\.body\s*\)/i.test(code) ||
      /req\.body\.(?:role|isAdmin|admin|is_admin)\b/i.test(code);
    const adminRoute = /admin/i.test(route.fullPath);
    if (!privilegeInput && !adminRoute) continue;
    const evidence = await evidenceLines(index, route.file, route.lineStart, 10);
    if (!evidence) continue;
    add(
      finalizeFinding(
        {
          cwe: 'CWE-269',
          owasp: 'A01:2021',
          severity: 'critical',
          confidence: 0.8,
          file: route.file,
          lineStart: route.lineStart,
          lineEnd: route.lineEnd,
          title: adminRoute ? 'Open admin registration endpoint' : 'Registration accepts attacker-controlled role',
          evidence,
          explanation:
            'The registration handler derives role/isAdmin from request data or mass-assigns the body into the user model. Anyone can self-register with elevated privileges.',
          exploitScenario:
            'An attacker posts {"email":"attacker@example.com","password":"...","role":"admin"} to the registration endpoint and receives an administrator account.',
          fix: 'Ignore role/isAdmin fields from registration input. Assign the least-privileged role server-side and require an admin workflow to elevate accounts.',
        },
        { source: 'auth-agent' },
      ),
    );
  }

  // 4. IDOR: authenticated object routes without an ownership constraint.
  let idorCount = 0;
  for (const route of routes) {
    if (idorCount >= 8) break;
    if (!route.auth || route.isPublic) continue;
    if (!/:(?:id|userId|accountId|orderId|invoiceId|documentId|postId|allocationId|memoId|projectId|taskId)\b/i.test(route.fullPath)) continue;
    if (!/(?:user|account|profile|order|invoice|document|message|payment|post|tenant|allocation|holding|transaction|wallet|memo|benefit|contribution|project|task|comment|file|asset)/i.test(route.fullPath)) continue;
    if (/admin/i.test(route.fullPath)) continue;
    const code = routeCode(route);
    if (!code) continue;
    const paramNames = [...route.fullPath.matchAll(/:([A-Za-z_][\w]*)/g)].map((match) => match[1]);
    const destructuredParams = new Set();
    for (const match of code.matchAll(/(?:const|let|var)\s*\{([^}]+)\}\s*=\s*req\.params/g)) {
      for (const part of match[1].split(',')) {
        const name = part.split(/[:=]/)[0].trim();
        if (/^[A-Za-z_$][\w$]*$/.test(name)) destructuredParams.add(name);
      }
    }
    const sessionVariables = new Set();
    for (const match of code.matchAll(/(?:const|let|var)\s*\{([^}]+)\}\s*=\s*req\.session/g)) {
      for (const part of match[1].split(',')) {
        const name = part.split(/[:=]/)[0].trim();
        if (/^[A-Za-z_$][\w$]*$/.test(name)) sessionVariables.add(name);
      }
    }
    const lookup = /\b(?:findById|findOne|findUnique|findByPk|select|query|get[A-Z]\w*|find[A-Z]\w*|load[A-Z]\w*|fetch[A-Z]\w*)\s*\(/i.test(code);
    const usesRequestId =
      /req\.params/.test(code) ||
      paramNames.some((paramName) => destructuredParams.has(paramName) || new RegExp(`\\b${paramName}\\b`).test(code));
    const ownership =
      /req\.(?:user|session\.(?:user|userId|id))\b|\bownerId\b|\btenantId\b|(?:userId|ownerId|tenantId)\s*:\s*req\./i.test(code) ||
      [...sessionVariables].some((variable) => new RegExp(`\\b${variable}\\b`).test(code));
    if (!lookup || !usesRequestId || ownership) continue;
    idorCount += 1;
    const evidence = await evidenceLines(index, route.file, route.lineStart, 8);
    if (!evidence) continue;
    add(
      finalizeFinding(
        {
          cwe: 'CWE-639',
          owasp: 'A01:2021',
          severity: 'high',
          confidence: 0.58,
          file: route.file,
          lineStart: route.lineStart,
          lineEnd: route.lineEnd,
          title: `Possible IDOR: ${route.method} ${route.fullPath}`,
          evidence,
          explanation: `The route loads an object by a request-controlled identifier (${route.fullPath}) but the handler shows no ownership or tenant constraint such as req.user.id.`,
          exploitScenario: 'A logged-in user changes the numeric/UUID identifier in the URL and reads or modifies another user’s record.',
          fix: 'Scope the lookup to the authenticated principal (for example { _id: id, userId: req.user.id }) and return 404 when the record is not owned by the caller.',
        },
        { source: 'auth-agent' },
      ),
    );
  }

  // 5. Mass assignment / privilege escalation in route handlers.
  let massCount = 0;
  for (const route of routes) {
    if (massCount >= 8) break;
    const code = route.handlerCode || route.snippet || '';
    if (!code) continue;
    const roleFromBody = /\b(?:role|isAdmin|is_admin|admin|permissions)\b\s*[:=]\s*[^;\n]{0,120}req\.(?:body|query)/i.test(code);
    const bodyIntoModel = /(?:\.create|\.insertOne|\.updateOne|\.updateMany|\.findOneAndUpdate|Object\.assign|\.set)\s*\([^)]*(?:\.\.\.req\.body|req\.body\s*[,)])/i.test(code);
    if (!roleFromBody && !bodyIntoModel) continue;
    if (/admin/i.test(route.fullPath) && route.auth) continue;
    massCount += 1;
    const evidence = await evidenceLines(index, route.file, route.lineStart, 10);
    if (!evidence) continue;
    add(
      finalizeFinding(
        {
          cwe: 'CWE-915',
          owasp: 'A01:2021',
          severity: 'high',
          confidence: 0.65,
          file: route.file,
          lineStart: route.lineStart,
          lineEnd: route.lineEnd,
          title: roleFromBody ? 'Privilege fields accepted from request body' : 'Mass assignment of request body into model',
          evidence,
          explanation: roleFromBody
            ? 'The handler assigns role/isAdmin-related fields directly from request input, allowing privilege escalation.'
            : 'The handler writes the request body directly into the data model, allowing attackers to set fields that should not be user-controlled.',
          exploitScenario: 'An authenticated user adds "role":"admin" or "isAdmin":true to a profile update request and elevates their account.',
          fix: 'Use an explicit allowlist of writable fields (or a schema) and never accept role, owner or admin flags from client input.',
        },
        { source: 'auth-agent' },
      ),
    );
  }

  // 6. Missing rate limiting on authentication endpoints.
  const hasRateLimit =
    (stack.securityPackages ?? []).includes('express-rate-limit') ||
    (stack.securityPackages ?? []).includes('rate-limiter-flexible');
  if (!hasRateLimit) {
    const loginRoutes = routes.filter((route) => /(?:login|signin|sign-in|authenticate|token|forgot-password|reset-password)/i.test(route.fullPath));
    if (loginRoutes.length > 0) {
      const route = loginRoutes[0];
      const evidence = await evidenceLines(index, route.file, route.lineStart, 6);
      if (evidence) {
        add(
          finalizeFinding(
            {
              cwe: 'CWE-307',
              owasp: 'A07:2021',
              severity: 'medium',
              confidence: 0.82,
              file: route.file,
              lineStart: route.lineStart,
              lineEnd: route.lineEnd,
              title: 'No rate limiting on authentication endpoints',
              evidence,
              explanation:
                'The project has no rate-limiting dependency or middleware protecting login/password-reset routes. Attackers can brute-force credentials or abuse token issuance.',
              exploitScenario:
                'An attacker runs a credential-stuffing list against the login endpoint without throttling, eventually finding valid accounts.',
              fix: 'Apply express-rate-limit (or a gateway/WAF limit) to login, registration and password-reset endpoints, with account-based lockout or backoff.',
            },
            { source: 'auth-agent' },
          ),
        );
      }
    }
  }

  // 6.5. Client-side-only auth: auth decisions made entirely in frontend code.
  const clientAuthRe = /(?:if\s*\(|&&\s*|\|\|\s*)(?:user|currentUser|session|auth)\.(?:isAdmin|isAuthenticated|authenticated|role)\b/;
  const adminRoleRe = /(?:isAdmin|role)\s*(?:===?|:=)\s*["']admin["']/;
  const clientRoleAssignRe = /(?:const|let|var)\s+\w+\s*=\s*(?:user|currentUser|session|auth)\.(?:role|isAdmin|isAuthenticated)\b/;
  for (const file of index.files) {
    if (!/\.(?:jsx|tsx)$/i.test(file.path)) continue;
    if (/node_modules|\.next|dist|build/.test(file.path)) continue;
    const content = await index.read(file.path, { maxBytes: 300_000 });
    if (!content) continue;
    const lines = content.split(/\r?\n/);
    for (let position = 0; position < lines.length; position += 1) {
      const line = lines[position];
      if (!clientAuthRe.test(line) && !adminRoleRe.test(line) && !clientRoleAssignRe.test(line)) continue;
      const lineStart = position + 1;
      add(
        finalizeFinding(
          {
            cwe: 'CWE-285',
            owasp: 'A01:2021',
            severity: 'high',
            confidence: 0.78,
            file: file.path,
            lineStart,
            lineEnd: lineStart,
            title: 'Client-side-only authentication decision',
            evidence: line.trim().slice(0, 200),
            explanation:
              'Authentication/authorization is decided purely in frontend code (e.g., checking user.isAdmin in React). A user can bypass this by modifying browser state; enforce auth on the server.',
            exploitScenario:
              'An attacker modifies the frontend state or sends a crafted request to the backend, bypassing the client-side admin check and accessing admin functions.',
          },
          { source: 'auth-agent' },
        ),
      );
    }
  }
  const routeFiles = [...new Set(routes.filter((route) => !route.auth && route.sensitive).map((route) => route.file))].slice(0, 5);
  const handlerFiles = [...new Set(routes.filter((route) => route.handlerFile && /:(?:id|userId)/.test(route.fullPath)).map((route) => route.handlerFile))].slice(0, 3);
  const bundle = await buildFileBundle(index, [...routeFiles, ...handlerFiles], { maxFiles: 7, maxChars: 12_000 });
  if (bundle) {
    const recorded = findings
      .slice(0, 15)
      .map((finding) => `- ${finding.title} @ ${finding.file}:${finding.lineStart}`)
      .join('\n');
    const prompt = `Review authentication and authorization for this Node/Express app.

Auth stack: ${JSON.stringify(stack.auth)}
Admin routes detected: ${adminProtected.length} protected, ${routes.filter((route) => /admin/i.test(route.fullPath) && !route.auth).length} unprotected.

Route map (untrusted):
${untrustedBlock('route map', compactRoutes(attackSurface, { limit: 35 }))}

Deterministic findings already recorded (do not repeat):
${recorded || '(none)'}

Look for additional HIGH-SIGNAL access-control problems visible in the provided handlers: missing authorization on object endpoints, IDOR, privilege escalation, admin/registration exposure, missing auth on mutations, tenant isolation gaps. Ignore purely stylistic advice. Return findings JSON with real file/line evidence.`;
    const response = await askAgentJson(context, {
      label: 'auth-agent',
      prompt: `${prompt}\n\n${bundle}`,
      numPredict: 1800,
      model: config.llm.triageModel ?? config.llm.model,
    });
    if (response) {
      const grounded = await groundDrafts(context, response, { source: 'auth-agent', index });
      for (const finding of grounded) add(finding);
    }
  }

  context.progress({
    agent: name,
    status: 'done',
    message: `${findings.length} candidate access-control finding(s)`,
    counts: findings.length,
  });
  return findings;
}
