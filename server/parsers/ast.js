/**
 * CORE - to be rewritten by hand.
 *
 * Static Express attack-surface extraction with Babel. Determines routers,
 * mounts, middleware chains, auth coverage and input sources. Deterministic;
 * no repository code is executed.
 */
import path from 'node:path';
import { parse } from '@babel/parser';
import traverseModule from '@babel/traverse';
import { isSourceFile } from '../ingest/file-index.js';
import { isTestPath, safeError, truncate } from '../utils.js';

const traverse = traverseModule.default ?? traverseModule;

const METHODS = new Set(['get', 'post', 'put', 'patch', 'delete', 'del', 'head', 'options', 'all']);
const AUTH_RE = /(?:^|_)(?:require_?auth|requires_?auth|ensure_?auth|is_?auth|isauth|isauthenticated|auth_?middleware|auth_?required|authenticate|authenticate_?jwt|authorize|authorise|verify_?token|verify_?jwt|validate_?token|check_?auth|check_?jwt|require_?login|require_?user|ensure_?login|ensure_?logged_?in|is_?logged_?in|jwt_?auth|admin_?only|require_?role|restrict_?to|session_?auth|auth_?guard|protect|authcheck)(?:$|_)/i;
const AUTH_EXACT = new Set(['auth', 'protect', 'authenticated', 'requireauth', 'requireuser', 'isloggedin', 'loggedin', 'authrequired']);
const PUBLIC_RE = /(?:^|\/)(?:login|signin|sign-in|register|signup|sign-up|logout|refresh|refresh-token|health|healthz|ready|readiness|live|public|status|forgot-password|reset-password|verify-email|confirm-email|favicon\.ico|robots\.txt)(?:\/|$)/i;
const SENSITIVE_RE = /(?:admin|internal|manage|users?|accounts?|profiles?|orders?|payments?|billing|invoices?|messages?|uploads?|settings|roles?|permissions?|keys?|tokens?|documents?|reports?)/i;
const HANDLER_AUTH_RE = /\breq\.(?:user|session\.user|session\.userId|isAuthenticated)\b|\.isAuthenticated\s*\(|passport\.authenticate|jwt\.verify\s*\(|verifyIdToken\s*\(|getServerSession\s*\(|ctx\.state\.user/i;
const OWNERSHIP_RE = /(?:user|owner|tenant|account|customer)(?:Id|_id|\.id)[^\n]{0,60}(?:===|==|!==|!=|eq\s*\(|in\s*\[)|where[^\n]{0,80}(?:user|owner|tenant)(?:Id|_id)/i;

const PARSE_OPTIONS = {
  sourceType: 'unambiguous',
  errorRecovery: true,
  allowReturnOutsideFunction: true,
  allowAwaitOutsideFunction: true,
  allowImportExportEverywhere: true,
  plugins: [
    'jsx',
    'typescript',
    'decorators-legacy',
    'classProperties',
    'classPrivateProperties',
    'classPrivateMethods',
    'objectRestSpread',
    'optionalChaining',
    'nullishCoalescingOperator',
    'dynamicImport',
    'topLevelAwait',
    'importMeta',
    'logicalAssignment',
    'numericSeparator',
    'exportDefaultFrom',
    'exportNamespaceFrom',
  ],
};

function parseCode(code, file) {
  const extensions = path.extname(file).toLowerCase();
  const options = { ...PARSE_OPTIONS };
  if (extensions !== '.ts' && extensions !== '.tsx') {
    options.plugins = options.plugins.filter((plugin) => plugin !== 'typescript');
  }
  try {
    return parse(code, options);
  } catch {
    try {
      return parse(code, {
        sourceType: 'unambiguous',
        errorRecovery: true,
        plugins: extensions === '.tsx' ? ['jsx', 'typescript'] : ['jsx'],
      });
    } catch (error) {
      return { error: safeError(error) };
    }
  }
}

function literalPath(node) {
  if (!node) return null;
  if (node.type === 'StringLiteral') return node.value;
  if (node.type === 'TemplateLiteral' && node.expressions.length === 0) {
    return node.quasis.map((part) => part.value.cooked ?? '').join('');
  }
  return null;
}

function expressionName(node) {
  if (!node) return null;
  if (node.type === 'Identifier') return node.name;
  if (node.type === 'MemberExpression' && !node.computed) return expressionName(node.property);
  if (node.type === 'CallExpression') {
    return expressionName(node.callee);
  }
  return null;
}

function isAuthName(name) {
  if (!name) return false;
  const normalized = String(name).replace(/[^a-z0-9_]/gi, '');
  return AUTH_EXACT.has(normalized.toLowerCase()) || AUTH_RE.test(normalized);
}

function flattenArgs(nodes) {
  const output = [];
  for (const node of nodes ?? []) {
    if (node?.type === 'ArrayExpression') output.push(...flattenArgs(node.elements));
    else if (node?.type === 'SpreadElement') output.push(...flattenArgs([node.argument]));
    else if (node) output.push(node);
  }
  return output;
}

function calleeInfo(call) {
  const callee = call?.callee;
  if (!callee) return { object: null, property: null, router: null, routePath: null };
  if (callee.type === 'MemberExpression') {
    const property = callee.computed ? literalPath(callee.property) : callee.property?.name;
    const object = callee.object;
    if (object?.type === 'Identifier') {
      return { object: object.name, property, router: object.name, routePath: null };
    }
    if (
      object?.type === 'CallExpression' &&
      object.callee?.type === 'MemberExpression' &&
      (object.callee.property?.name === 'route' || object.callee.property?.value === 'route') &&
      object.callee.object?.type === 'Identifier'
    ) {
      return {
        object: object.callee.object.name,
        property,
        router: object.callee.object.name,
        routePath: literalPath(object.arguments?.[0]),
      };
    }
  }
  return { object: null, property: null, router: null, routePath: null };
}

function isExpressFactory(call, fileCode) {
  if (!call) return false;
  const callee = call.callee;
  if (!callee) return false;
  if (callee.type === 'Identifier') {
    return callee.name === 'express' || (callee.name === 'Router' && /\b(?:from|require\()\s*['"]express['"]/.test(fileCode));
  }
  if (callee.type === 'MemberExpression') {
    const property = callee.property?.name ?? callee.property?.value;
    if (property === 'Router') return true;
  }
  if (callee.type === 'CallExpression' && callee.callee?.type === 'Identifier' && callee.callee.name === 'require') {
    const spec = literalPath(callee.arguments?.[0]);
    return spec === 'express';
  }
  return false;
}

function isRouterFactory(call, fileCode) {
  if (!call) return false;
  if (call.type === 'NewExpression') {
    return call.callee?.name === 'Router';
  }
  if (!isExpressFactory(call, fileCode)) return false;
  const callee = call.callee;
  if (callee.type === 'MemberExpression') {
    return (callee.property?.name ?? callee.property?.value) === 'Router';
  }
  if (callee.type === 'Identifier') return callee.name === 'Router';
  if (callee.type === 'CallExpression') {
    // require('express').Router()
    return false;
  }
  return false;
}

function isAppFactory(call, fileCode) {
  if (!isExpressFactory(call, fileCode)) return false;
  const callee = call.callee;
  if (callee.type === 'Identifier' && callee.name === 'express') return true;
  if (callee.type === 'Identifier' && callee.name === 'Router') return false;
  if (callee.type === 'CallExpression' && callee.callee?.name === 'require') return true;
  if (callee.type === 'MemberExpression') return (callee.property?.name ?? callee.property?.value) !== 'Router';
  return false;
}

function getFunctionCode(code, node) {
  if (!node?.start && node?.start !== 0) return '';
  return truncate(code.slice(node.start, node.end), 5000);
}

function collectFunctions(ast, code, file) {
  const functions = new Map();
  const paramsOf = (node) =>
    (node?.params ?? [])
      .map((param) => (param?.type === 'Identifier' ? param.name : null))
      .filter(Boolean);
  traverse(ast, {
    FunctionDeclaration(nodePath) {
      const name = nodePath.node.id?.name;
      if (name) {
        functions.set(name, {
          code: getFunctionCode(code, nodePath.node),
          line: nodePath.node.loc?.start.line ?? null,
          params: paramsOf(nodePath.node),
        });
      }
    },
    VariableDeclarator(nodePath) {
      const { id, init } = nodePath.node;
      if (id?.type !== 'Identifier' || !init) return;
      if (init.type === 'ArrowFunctionExpression' || init.type === 'FunctionExpression') {
        functions.set(id.name, {
          code: getFunctionCode(code, init),
          line: init.loc?.start.line ?? null,
          params: paramsOf(init),
        });
      }
    },
    AssignmentExpression(nodePath) {
      const { left, right } = nodePath.node;
      if (!right || (right.type !== 'ArrowFunctionExpression' && right.type !== 'FunctionExpression')) return;
      if (left.type === 'MemberExpression' && !left.computed) {
        const name = left.property?.name;
        if (name) {
          functions.set(name, {
            code: getFunctionCode(code, right),
            line: right.loc?.start.line ?? null,
            params: paramsOf(right),
          });
        }
      }
    },
  });
  return functions;
}

function collectImports(ast) {
  const imports = new Map();
  traverse(ast, {
    ImportDeclaration(nodePath) {
      const source = nodePath.node.source.value;
      for (const specifier of nodePath.node.specifiers) {
        const local = specifier.local?.name;
        if (!local) continue;
        let imported = 'default';
        if (specifier.type === 'ImportSpecifier') imported = specifier.imported?.name ?? specifier.imported?.value;
        else if (specifier.type === 'ImportNamespaceSpecifier') imported = '*';
        imports.set(local, { source, imported });
      }
    },
    VariableDeclarator(nodePath) {
      const { id, init } = nodePath.node;
      if (!init) return;
      if (
        init.type === 'CallExpression' &&
        init.callee?.type === 'Identifier' &&
        init.callee.name === 'require'
      ) {
        const source = literalPath(init.arguments?.[0]);
        if (!source) return;
        if (id.type === 'Identifier') {
          imports.set(id.name, { source, imported: 'default' });
        } else if (id.type === 'ObjectPattern') {
          for (const property of id.properties) {
            const local = property.value?.name ?? property.key?.name;
            const imported = property.key?.name ?? property.value?.name;
            if (local) imports.set(local, { source, imported });
          }
        }
      } else if (
        init.type === 'MemberExpression' &&
        init.object?.type === 'CallExpression' &&
        init.object.callee?.name === 'require'
      ) {
        const source = literalPath(init.object.arguments?.[0]);
        if (source && id.type === 'Identifier') {
          imports.set(id.name, {
            source,
            imported: init.property?.name ?? init.property?.value ?? 'default',
            namespaceMember: true,
          });
        }
      } else if (init.type === 'NewExpression' && init.callee?.type === 'Identifier' && id.type === 'Identifier') {
        // const handler = new SessionHandler(db) -> link instance to its class import.
        imports.set(id.name, { imported: init.callee.name, instanceOf: init.callee.name });
      }
    },
  });
  return imports;
}

function collectExports(ast) {
  const exported = new Set();
  traverse(ast, {
    AssignmentExpression(nodePath) {
      const { left, right } = nodePath.node;
      if (!left || !right) return;
      const leftText = left.type === 'MemberExpression'
        ? `${left.object?.name ?? ''}.${left.property?.name ?? left.property?.value ?? ''}`
        : '';
      if (/^(?:module\.exports|exports\.)/.test(leftText)) {
        if (right.type === 'Identifier') exported.add(right.name);
        if (right.type === 'ObjectExpression') {
          for (const property of right.properties) {
            if (property.value?.type === 'Identifier') exported.add(property.value.name);
          }
        }
      }
    },
    ExportDefaultDeclaration(nodePath) {
      const node = nodePath.node.declaration;
      if (node?.type === 'Identifier') exported.add(node.name);
    },
    ExportNamedDeclaration(nodePath) {
      for (const specifier of nodePath.node.specifiers ?? []) {
        const local = specifier.local?.name;
        if (local) exported.add(local);
      }
    },
  });
  return exported;
}

function analyzeFile(code, file) {
  const ast = parseCode(code, file);
  if (ast.error) return { file, error: ast.error, routes: [], mounts: [], routers: new Map(), imports: new Map(), functions: new Map(), exports: new Set() };

  const hasExpress = /\bexpress\b/.test(code) || /from\s+['"]express['"]|require\(\s*['"]express['"]\s*\)/.test(code);
  const routers = new Map();
  const routes = [];
  const mounts = [];
  const localAuth = [];

  if (hasExpress) {
    traverse(ast, {
      VariableDeclarator(nodePath) {
        const { id, init } = nodePath.node;
        if (id?.type !== 'Identifier' || !init || init.type !== 'CallExpression') return;
        if (isAppFactory(init, code)) routers.set(id.name, { type: 'app', line: init.loc?.start.line });
        else if (isRouterFactory(init, code)) routers.set(id.name, { type: 'router', line: init.loc?.start.line });
      },
    });
  }

  const functions = collectFunctions(ast, code, file);
  const imports = collectImports(ast);
  const exports = collectExports(ast);

  // Route-registration modules receive the Express app as a parameter
  // (module.exports = (app) => { app.get('/x', ...) }) instead of creating one.
  for (const [functionName, fn] of functions) {
    for (const param of fn.params) {
      if (routers.has(param)) continue;
      const routeCall = new RegExp(
        "\\b" + param + "\\s*\\.\\s*(?:get|post|put|patch|delete|del|head|options|all|use)\\s*\\(\\s*['\"`]\\/",
        'i',
      );
      if (!routeCall.test(fn.code)) continue;
      routers.set(param, {
        type: 'function-app',
        line: fn.line,
        ownerFunction: functionName,
        exported: exports.has(functionName),
      });
    }
  }

  if (routers.size > 0) {
    traverse(ast, {
      CallExpression(nodePath) {
        const call = nodePath.node;
        const info = calleeInfo(call);
        if (!info.router || !routers.has(info.router)) return;
        const property = info.property;
        if (!property) return;

        if (property === 'use') {
          const args = flattenArgs(call.arguments);
          let basePath = '/';
          let rest = args;
          const firstPath = literalPath(args[0]);
          if (firstPath !== null) {
            basePath = firstPath || '/';
            rest = args.slice(1);
          }
          const middlewareNames = rest.map((node) => expressionName(node)).filter(Boolean);
          const authNames = middlewareNames.filter(isAuthName);
          const targetNodes = rest.filter((node) => {
            if (node.type === 'Identifier') {
              return routers.has(node.name) || !isAuthName(node.name);
            }
            return node.type === 'CallExpression';
          });

          const routerTarget = targetNodes
            .slice()
            .sort((a, b) => {
              const rank = (node) => {
                if (node.type === 'Identifier' && routers.has(node.name)) return 0;
                if (node.type === 'Identifier' && !isAuthName(node.name)) return 1;
                if (node.type === 'CallExpression' && node.callee?.name === 'require') return 2;
                return 3;
              };
              return rank(a) - rank(b);
            })
            .find((node) => {
              if (node.type === 'Identifier') return !isAuthName(node.name);
              return node.type === 'CallExpression';
            });

          if (routerTarget) {
            let targetVar = null;
            let targetSpec = null;
            if (routerTarget.type === 'Identifier') targetVar = routerTarget.name;
            if (routerTarget.type === 'CallExpression' && routerTarget.callee?.name === 'require') {
              targetSpec = literalPath(routerTarget.arguments?.[0]);
            }
            mounts.push({
              file,
              ownerVar: info.router,
              path: basePath,
              targetVar,
              targetSpec,
              authNames,
              middlewareNames,
              line: call.loc?.start.line ?? null,
            });
          } else if (authNames.length > 0 || middlewareNames.some(isAuthName)) {
            localAuth.push({
              file,
              ownerVar: info.router,
              basePath,
              names: authNames.length ? authNames : middlewareNames.filter(isAuthName),
              line: call.loc?.start.line ?? null,
              global: basePath === '/',
            });
          } else if (middlewareNames.some(isAuthName)) {
            localAuth.push({ file, ownerVar: info.router, basePath, names: middlewareNames, line: call.loc?.start.line ?? null, global: basePath === '/' });
          }
          return;
        }

        if (property === 'route') return;

        if (METHODS.has(property)) {
          const args = flattenArgs(call.arguments);
          let routePath = info.routePath;
          let handlers = args;
          if (routePath === null) {
            routePath = literalPath(args[0]);
            handlers = args.slice(1);
          }
          if (routePath === null) return;
          const handlerNode = handlers.at(-1);
          if (!handlerNode) return;
          const middlewareNodes = handlers.slice(0, -1);
          const middleware = middlewareNodes.map(expressionName).filter(Boolean);
          const handlerName = expressionName(handlerNode);
          routes.push({
            file,
            ownerVar: info.router,
            method: property === 'del' ? 'delete' : property.toUpperCase(),
            path: routePath || '/',
            middleware,
            authNames: middleware.filter(isAuthName),
            handlerName,
            handlerNode,
            lineStart: call.loc?.start.line ?? null,
            lineEnd: call.loc?.end.line ?? null,
            snippet: truncate(code.slice(call.start, call.end), 3500),
          });
        }
      },
    });
  }

  return { file, code, routes, mounts, routers, localAuth, functions, imports, exports, hasExpress };
}

function joinPaths(...parts) {
  const segments = parts
    .filter((part) => part !== null && part !== undefined && part !== '')
    .flatMap((part) => String(part).split('/'))
    .filter((segment) => segment && segment !== '.');
  return `/${segments.join('/')}`.replace(/\/{2,}/g, '/');
}

function resolveImportPath(fromFile, source, index) {
  if (!source || !source.startsWith('.')) return null;
  const base = path.posix.normalize(path.posix.join(path.posix.dirname(fromFile), source));
  const candidates = [
    base,
    `${base}.js`, `${base}.ts`, `${base}.jsx`, `${base}.tsx`, `${base}.mjs`, `${base}.cjs`,
    `${base}/index.js`, `${base}/index.ts`, `${base}/index.jsx`, `${base}/index.tsx`,
  ];
  return candidates.find((candidate) => index.has(candidate)) ?? null;
}

function extractSources(code) {
  const sources = new Set();
  for (const match of String(code ?? '').matchAll(/\breq\s*\.\s*(body|query|params|headers|cookies|files?|file)\b/g)) {
    sources.add(match[1].replace(/s$/, '') === 'file' ? 'files' : match[1]);
  }
  for (const match of String(code ?? '').matchAll(/\breq\s*\[\s*['"](body|query|params|headers|cookies|files?)['"]\s*\]/g)) {
    sources.add(match[1]);
  }
  return [...sources];
}

function unwrapHandler(node) {
  let current = node;
  for (let depth = 0; depth < 4; depth += 1) {
    if (
      current?.type === 'CallExpression' &&
      current.arguments?.length > 0 &&
      ['asyncHandler', 'catchAsync', 'wrapAsync', 'asyncMiddleware'].includes(expressionName(current.callee))
    ) {
      current = current.arguments[0];
    } else break;
  }
  return current;
}

function resolveHandler(route, parsedFiles, index) {
  const node = unwrapHandler(route.handlerNode);
  let inlineCode = '';
  if (node && (node.type === 'ArrowFunctionExpression' || node.type === 'FunctionExpression')) {
    inlineCode = truncate(parsedFiles.get(route.file)?.code.slice(node.start, node.end) ?? '', 5000);
  } else if (node?.type === 'CallExpression') {
    const inner = unwrapHandler(node);
    if (inner !== node) return resolveHandler({ ...route, handlerNode: inner }, parsedFiles, index);
  }

  const memberName = node?.type === 'MemberExpression'
    ? node.property?.name ?? node.property?.value
    : null;
  const objectName = node?.type === 'MemberExpression' && node.object?.type === 'Identifier'
    ? node.object.name
    : null;
  const functionName = memberName ?? route.handlerName;
  const current = parsedFiles.get(route.file);
  if (!functionName) return { code: inlineCode, file: route.file, name: null };

  const local = current?.functions.get(functionName);
  if (local) return { code: local.code, file: route.file, name: functionName };

  const importKey = objectName ?? functionName;
  let imported = current?.imports.get(importKey);
  if (imported?.instanceOf) {
    const classImport = current?.imports.get(imported.instanceOf);
    if (classImport) imported = { ...classImport, instanceOf: imported.instanceOf };
  }
  if (imported?.source) {
    const targetFile = resolveImportPath(route.file, imported.source, index);
    if (targetFile) {
      const target = parsedFiles.get(targetFile);
      const lookupName = objectName && memberName ? memberName : imported.imported !== 'default' ? imported.imported : functionName;
      const fn = target?.functions.get(lookupName) ?? target?.functions.get(functionName) ?? (lookupName !== '*' ? target?.functions.get(lookupName) : null);
      if (fn) return { code: fn.code, file: targetFile, name: lookupName };
    }
  }
  return { code: inlineCode, file: route.file, name: functionName };
}

function collectModels(routeFiles) {
  const models = [];
  for (const parsed of routeFiles) {
    if (!parsed.code) continue;
    for (const match of parsed.code.matchAll(/(?:mongoose\.)?model\s*\(\s*['"]([A-Za-z0-9_]+)['"]/g)) {
      models.push({ name: match[1], fields: [], source: parsed.file, framework: 'mongoose' });
    }
    for (const match of parsed.code.matchAll(/sequelize\.define\s*\(\s*['"]([A-Za-z0-9_]+)['"]/gi)) {
      models.push({ name: match[1], fields: [], source: parsed.file, framework: 'sequelize' });
    }
    for (const match of parsed.code.matchAll(/\b(?:FROM|INTO|UPDATE)\s+([A-Za-z_][A-Za-z0-9_]*)/g)) {
      if (!['SELECT', 'WHERE'].includes(match[1].toUpperCase())) {
        models.push({ name: match[1], fields: [], source: parsed.file, framework: 'sql' });
      }
    }
  }
  const unique = new Map();
  for (const model of models) unique.set(`${model.framework}:${model.name}`, model);
  return [...unique.values()].slice(0, 80);
}

/**
 * Parse all JS/TS files and compose router mounts into full routes with auth
 * coverage, handler checks and input sources.
 */
export async function parseRepository(index, { maxFiles = 700, includeTests = false } = {}) {
  const sourceFiles = index
    .sourceFiles(maxFiles)
    .filter((file) => !/\.min\.(?:js|css)$/i.test(file.path))
    .filter((file) => includeTests || !isTestPath(file.path));
  const parsedFiles = new Map();
  const parseErrors = [];

  for (const file of sourceFiles) {
    const code = await index.read(file.path, { maxBytes: 400_000 });
    if (!code) continue;
    const parsed = analyzeFile(code, file.path);
    if (parsed.error) {
      parseErrors.push({ file: file.path, error: parsed.error });
      continue;
    }
    parsedFiles.set(file.path, parsed);
  }

  // Prisma models
  const models = [...collectModels([...parsedFiles.values()])];
  for (const file of index.files.filter((entry) => entry.ext === '.prisma')) {
    if (!includeTests && isTestPath(file.path)) continue;
    const code = await index.read(file.path);
    if (!code) continue;
    for (const match of code.matchAll(/model\s+(\w+)\s*\{([\s\S]*?)\}/g)) {
      const fields = [];
      for (const line of match[2].split(/\r?\n/)) {
        const field = line.trim().match(/^(\w+)\s+(\w+)/);
        if (field && !field[1].startsWith('@@')) fields.push(field[1]);
      }
      models.push({ name: match[1], fields, source: file.path, framework: 'prisma' });
    }
  }

  // Resolve handlers so checks inside controllers count towards auth coverage.
  const handlerCache = new Map();
  for (const parsed of parsedFiles.values()) {
    for (const route of parsed.routes) {
      const handler = resolveHandler(route, parsedFiles, index);
      route.handlerFile = handler.file;
      route.handlerCode = handler.code;
      route.handlerNameResolved = handler.name;
      route.handlerAuthChecks = HANDLER_AUTH_RE.test(handler.code);
      route.handlerOwnershipChecks = OWNERSHIP_RE.test(handler.code);
      handlerCache.set(`${route.file}:${route.lineStart}:${route.method}:${route.path}`, handler);
    }
  }

  // Build node prefixes by traversing mounts from express apps.
  const collected = [];
  const prefixesByNode = new Map();
  const visitedMountTargets = new Set();
  const rootApps = [];
  for (const parsed of parsedFiles.values()) {
    for (const [name, info] of parsed.routers) {
      if (info.type === 'app' || (info.type === 'function-app' && info.exported)) {
        rootApps.push({ file: parsed.file, varName: name });
      }
    }
  }

  const exportedRouter = (file) => {
    const parsed = parsedFiles.get(file);
    if (!parsed) return null;
    for (const name of parsed.exports) {
      if (parsed.routers.has(name)) return name;
    }
    if (parsed.routers.has('router')) return 'router';
    const withRoutes = [...parsed.routers.keys()].find((name) =>
      parsed.routes.some((route) => route.ownerVar === name),
    );
    return withRoutes ?? [...parsed.routers.keys()][0] ?? null;
  };

  function targetNode(mount, fromFile) {
    const parsed = parsedFiles.get(fromFile);
    if (mount.targetVar && parsed?.routers.has(mount.targetVar)) {
      return { file: fromFile, varName: mount.targetVar };
    }
    let targetFile = null;
    if (mount.targetVar) {
      const imported = parsed?.imports.get(mount.targetVar);
      if (imported) targetFile = resolveImportPath(fromFile, imported.source, index);
    }
    if (!targetFile && mount.targetSpec) targetFile = resolveImportPath(fromFile, mount.targetSpec, index);
    if (!targetFile || !parsedFiles.has(targetFile)) return null;
    const varName = exportedRouter(targetFile);
    if (!varName) return null;
    return { file: targetFile, varName };
  }

  function routeAuth(route) {
    const parsed = parsedFiles.get(route.file);
    const inherited = prefixesByNode.get(`${route.file}::${route.ownerVar}`) ?? [];
    const localApplies = (parsed?.localAuth ?? []).some((entry) => {
      if (entry.ownerVar !== route.ownerVar) return false;
      if (route.lineStart !== null && entry.line !== null && entry.line > route.lineStart) return false;
      if (entry.global) return true;
      if (entry.basePath === '/') return true;
      return route.path === entry.basePath || route.path.startsWith(`${entry.basePath.replace(/\/$/, '')}/`);
    });
    const localNames = (parsed?.localAuth ?? [])
      .filter((entry) => entry.ownerVar === route.ownerVar)
      .flatMap((entry) => entry.names);
    const inheritedAuth = inherited.some((entry) => entry.auth);
    const authNames = [...new Set([...route.authNames, ...(localApplies ? localNames : [])])];
    return {
      auth: authNames.length > 0 || inheritedAuth || route.handlerAuthChecks,
      authNames,
      inheritedAuth,
      localAuth: localApplies,
      handlerCheck: route.handlerAuthChecks,
    };
  }

  function walk(node, prefix, inheritedAuth, depth, chain) {
    if (depth > 6) return;
    const key = `${node.file}::${node.varName}::${prefix}`;
    if (chain.has(key)) return;
    const nextChain = new Set(chain);
    nextChain.add(key);
    const parsed = parsedFiles.get(node.file);
    if (!parsed) return;

    const nodeKey = `${node.file}::${node.varName}`;
    const existing = prefixesByNode.get(nodeKey) ?? [];
    prefixesByNode.set(nodeKey, [...existing, { prefix, auth: inheritedAuth }]);

    for (const route of parsed.routes) {
      if (route.ownerVar !== node.varName) continue;
      const fullPath = joinPaths(prefix, route.path);
      const authInfo = routeAuth({ ...route, authNames: route.authNames });
      const sources = extractSources(route.handlerCode || route.snippet);
      const isPublic = PUBLIC_RE.test(fullPath) && !/admin/i.test(fullPath);
      const sensitivePath = SENSITIVE_RE.test(fullPath);
      const mutating = !['GET', 'HEAD', 'OPTIONS'].includes(route.method);
      collected.push({
        id: `route_${collected.length + 1}`,
        file: route.file,
        method: route.method,
        path: route.path,
        fullPath,
        middleware: route.middleware,
        auth: authInfo.auth,
        authNames: authInfo.authNames,
        authSource: authInfo.handlerCheck
          ? 'handler check'
          : authInfo.authNames.length
            ? `middleware: ${authInfo.authNames.join(', ')}`
            : inheritedAuth
              ? 'mounted middleware'
              : 'none',
        inheritedAuth: authInfo.inheritedAuth,
        handler: route.handlerNameResolved ?? route.handlerName ?? '(inline)',
        handlerFile: route.handlerFile,
        lineStart: route.lineStart,
        lineEnd: route.lineEnd,
        sources,
        isPublic,
        sensitive: sensitivePath || mutating,
        ownershipChecks: route.handlerOwnershipChecks,
        handlerCode: route.handlerCode ?? '',
        snippet: route.snippet,
        authConfidence: route.handlerFile && !route.handlerCode ? 0.55 : 0.9,
      });
    }

    for (const mount of parsed.mounts) {
      if (mount.ownerVar !== node.varName) continue;
      const target = targetNode(mount, node.file);
      if (!target) continue;
      visitedMountTargets.add(`${target.file}::${target.varName}`);
      const mountAuth = mount.authNames.length > 0;
      walk(
        target,
        joinPaths(prefix, mount.path),
        inheritedAuth || mountAuth,
        depth + 1,
        nextChain,
      );
    }
  }

  const roots = rootApps.length
    ? rootApps
    : [...parsedFiles.values()]
        .filter((parsed) => parsed.routes.length > 0)
        .map((parsed) => ({ file: parsed.file, varName: exportedRouter(parsed.file) }))
        .filter((root) => root.varName);

  for (const root of roots) {
    walk(root, '', false, 0, new Set());
  }

  // Include routes in files that could not be composition-resolved, flagged as unmounted.
  const collectedKeys = new Set(collected.map((route) => `${route.file}:${route.lineStart}:${route.method}:${route.path}`));
  for (const parsed of parsedFiles.values()) {
    for (const route of parsed.routes) {
      const key = `${route.file}:${route.lineStart}:${route.method}:${route.path}`;
      if (collectedKeys.has(key)) continue;
      if (rootApps.length && !visitedMountTargets.has(`${route.file}::${route.ownerVar}`) && parsed.routes.length === 0) continue;
      const sources = extractSources(route.handlerCode || route.snippet);
      collected.push({
        id: `route_${collected.length + 1}`,
        file: route.file,
        method: route.method,
        path: route.path,
        fullPath: joinPaths(route.path),
        middleware: route.middleware,
        auth: route.handlerAuthChecks || isAuthName(route.authNames.join(' ')),
        authNames: route.authNames,
        authSource: route.handlerAuthChecks ? 'handler check' : route.authNames.length ? 'middleware' : 'none',
        inheritedAuth: false,
        handler: route.handlerNameResolved ?? route.handlerName ?? '(inline)',
        handlerFile: route.handlerFile,
        lineStart: route.lineStart,
        lineEnd: route.lineEnd,
        sources,
        isPublic: PUBLIC_RE.test(route.path) && !/admin/i.test(route.path),
        sensitive: SENSITIVE_RE.test(route.path) || !['GET', 'HEAD', 'OPTIONS'].includes(route.method),
        ownershipChecks: route.handlerOwnershipChecks,
        handlerCode: route.handlerCode ?? '',
        snippet: route.snippet,
        mounted: false,
        authConfidence: 0.5,
      });
    }
  }

  const seen = new Set();
  const routes = collected
    .filter((route) => {
      const key = `${route.file}:${route.lineStart}:${route.method}:${route.fullPath}`;
      if (seen.has(key)) return false;
      seen.add(key);
      return true;
    })
    .sort((a, b) => a.file.localeCompare(b.file) || (a.lineStart ?? 0) - (b.lineStart ?? 0));

  return {
    routes,
    models,
    routeFiles: [...new Set(routes.map((route) => route.file))],
    parseErrors,
    parseErrorsCount: parseErrors.length,
    parsedFileCount: parsedFiles.size,
    authCoverage: routes.length
      ? Math.round((routes.filter((route) => route.auth).length / routes.length) * 100)
      : 0,
    stats: {
      routes: routes.length,
      protectedRoutes: routes.filter((route) => route.auth).length,
      unprotectedRoutes: routes.filter((route) => !route.auth).length,
      sensitiveUnprotected: routes.filter((route) => !route.auth && route.sensitive).length,
      adminRoutes: routes.filter((route) => /admin/i.test(route.fullPath)).length,
      unprotectedAdminRoutes: routes.filter((route) => /admin/i.test(route.fullPath) && !route.auth).length,
      models: models.length,
    },
  };
}

export const astInternals = { parseCode, joinPaths, isAuthName, PUBLIC_RE, AUTH_RE };
