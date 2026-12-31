import assert from 'node:assert/strict';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { RepoIndex } from '../ingest/file-index.js';
import { astInternals, parseRepository } from '../parsers/ast.js';

const here = path.dirname(fileURLToPath(import.meta.url));
const fixture = path.join(here, 'fixtures', 'vulnerable-app');

async function parseFixture() {
  const index = await RepoIndex.build(fixture);
  const surface = await parseRepository(index, { includeTests: true });
  return { index, surface };
}

test('Auth middleware name detection recognises common conventions', () => {
  for (const name of ['requireAuth', 'isAuthenticated', 'ensureLoggedIn', 'protect', 'verifyJwt', 'adminOnly']) {
    assert.equal(astInternals.isAuthName(name), true, name);
  }
  for (const name of ['logger', 'expressJson', 'cors', 'bodyParser']) {
    assert.equal(astInternals.isAuthName(name), false, name);
  }
});

test('joinPaths composes nested mounts without duplicate slashes', () => {
  assert.equal(astInternals.joinPaths('/api', '/users/:id'), '/api/users/:id');
  assert.equal(astInternals.joinPaths('', '/health'), '/health');
  assert.equal(astInternals.joinPaths('/api/', '/admin/', '/users'), '/api/admin/users');
  assert.equal(astInternals.joinPaths('/a', '', '/b'), '/a/b');
});

test('parseRepository excludes test and fixture paths unless includeTests is set', async () => {
  const testRoot = await RepoIndex.build(here);
  const excluded = await parseRepository(testRoot);
  assert.equal(excluded.routes.length, 0);
  const index = await RepoIndex.build(fixture);
  const included = await parseRepository(index, { includeTests: true });
  assert.ok(included.routes.length >= 10);
});

test('parseRepository composes mounts, handlers and auth coverage', async () => {
  const { surface } = await parseFixture();
  const routes = surface.routes;
  assert.ok(routes.length >= 10);
  assert.deepEqual(surface.parseErrors, []);

  const route = (method, fullPath) => {
    const found = routes.find((item) => item.method === method && item.fullPath === fullPath);
    assert.ok(found, `missing route ${method} ${fullPath}`);
    return found;
  };

  const adminUsers = route('GET', '/api/admin/users');
  assert.equal(adminUsers.file, 'routes/admin.js');
  assert.equal(adminUsers.auth, false);
  assert.equal(adminUsers.sensitive, true);
  assert.equal(adminUsers.authSource, 'none');

  const deleteUser = route('DELETE', '/api/admin/users/:id');
  assert.equal(deleteUser.auth, false);
  assert.deepEqual(deleteUser.sources, ['params']);

  const makeAdmin = route('POST', '/api/admin/make-admin');
  assert.equal(makeAdmin.handler, 'makeAdmin');
  assert.match(makeAdmin.handlerCode, /findOneAndUpdate/);

  const getUser = route('GET', '/api/users/:id');
  assert.equal(getUser.auth, true);
  assert.match(getUser.authSource, /requireAuth/);
  assert.equal(getUser.handler, 'getUser');
  assert.match(getUser.handlerCode, /findById/);

  const register = route('POST', '/api/users/register');
  assert.equal(register.auth, false);
  assert.deepEqual(register.sources, ['body']);
  assert.match(register.handlerCode, /req\.body\.role/);

  const search = route('GET', '/api/users/search');
  assert.equal(search.auth, false);
  assert.equal(search.handler, 'searchUsers');
  assert.match(search.handlerCode, /db\.query/);

  const documents = route('GET', '/api/users/documents/:name');
  assert.equal(documents.auth, false);
  assert.equal(documents.handler, 'readDocument');

  const health = route('GET', '/health');
  assert.equal(health.isPublic, true);
  assert.equal(health.auth, false);

  assert.equal(surface.stats.protectedRoutes, 2);
  assert.equal(surface.stats.unprotectedAdminRoutes, 3);
  assert.equal(surface.authCoverage, 20);
  assert.ok(surface.models.some((model) => model.name === 'User' && model.framework === 'mongoose'));
});

test('parseRepository recovers routes registered by an app-factory function', async () => {
  const root = path.join(here, 'fixtures', 'registration-app');
  const index = await RepoIndex.build(root);
  const surface = await parseRepository(index, { includeTests: true });
  const route = (method, fullPath) => {
    const found = surface.routes.find((item) => item.method === method && item.fullPath === fullPath);
    assert.ok(found, `missing route ${method} ${fullPath}`);
    return found;
  };

  const dashboard = route('GET', '/dashboard');
  assert.equal(dashboard.auth, true);
  assert.match(dashboard.authSource, /isLoggedIn/);

  const allocations = route('GET', '/allocations/:userId');
  assert.equal(allocations.auth, true);
  assert.equal(allocations.handler, 'allocations');
  assert.equal(allocations.handlerFile, 'app/routes/session.js');
  assert.match(allocations.handlerCode, /getAllocations/);
  assert.ok(allocations.sources.includes('params'));

  const admin = route('GET', '/admin/users');
  assert.equal(admin.file, 'app/routes/admin.js');
  assert.equal(admin.auth, false);
  assert.equal(surface.stats.routes, 4);
});

test('parseCode recovers from invalid syntax without throwing', () => {
  const result = astInternals.parseCode('const broken = ;', 'broken.js');
  assert.ok(result.error);
  const good = astInternals.parseCode('const x = 1;', 'ok.js');
  assert.ok(!good.error);
});
