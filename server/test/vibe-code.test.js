import assert from 'node:assert/strict';
import test from 'node:test';
import { run as runSecrets } from '../agents/secrets.js';
import { run as runAuth } from '../agents/auth.js';

function buildSecretsContext(files) {
  return {
    index: {
      files,
      read: async (file) => {
        const entry = files.find((f) => f.path === file);
        return entry ? entry.content : null;
      },
    },
    stack: {
      frameworks: ['express', 'react'],
      backend: 'express',
      auth: 'session',
      envFiles: [],
      manifests: [],
      securityPackages: [],
      missingControls: [],
    },
    attackSurface: { routeFiles: [], routes: [] },
    scannerFindings: [],
    llmEnabled: false,
    signal: new AbortController().signal,
    progress: () => {},
  };
}

function buildAuthContext(files) {
  return {
    index: {
      files,
      read: async (file) => {
        const entry = files.find((f) => f.path === file);
        return entry ? entry.content : null;
      },
    },
    stack: {
      frameworks: ['express', 'react'],
      backend: 'express',
      auth: 'session',
      envFiles: [],
      manifests: [],
      securityPackages: [],
      missingControls: [],
    },
    attackSurface: {
      routeFiles: [],
      routes: [],
      stats: { routes: 0, protectedRoutes: 0, unprotectedRoutes: 0, sensitiveUnprotected: 0, adminRoutes: 0, unprotectedAdminRoutes: 0, models: 0 },
      authCoverage: 0,
    },
    scannerFindings: [],
    llmEnabled: false,
    signal: new AbortController().signal,
    progress: () => {},
  };
}

test('secrets agent detects VITE_ frontend secrets', async () => {
  const source = `import React from 'react';
const VITE_API_KEY = import.meta.env.VITE_STRIPE_SECRET_KEY || 'sk_live_abc123def456';
export function App() { return <div>hi</div>; }
`;
  const files = [{ path: 'app/components/App.jsx', content: source }];
  const findings = await runSecrets(buildSecretsContext(files));
  const secretFindings = findings.filter((f) => f.title === 'Frontend secret exposed in client bundle');
  assert.equal(secretFindings.length, 1);
  assert.equal(secretFindings[0].cwe, 'CWE-798');
  assert.equal(secretFindings[0].file, 'app/components/App.jsx');
  assert.equal(secretFindings[0].lineStart, 2);
});

test('secrets agent detects NEXT_PUBLIC_ frontend secrets', async () => {
  const source = `import React from 'react';
const NEXT_PUBLIC_JWT_SECRET = process.env.NEXT_PUBLIC_JWT_SECRET || 'super-secret';
export function App() { return <div>hi</div>; }
`;
  const files = [{ path: 'app/components/App.jsx', content: source }];
  const findings = await runSecrets(buildSecretsContext(files));
  const secretFindings = findings.filter((f) => f.title === 'Frontend secret exposed in client bundle');
  assert.equal(secretFindings.length, 1);
  assert.equal(secretFindings[0].cwe, 'CWE-798');
});

test('secrets agent ignores obvious placeholders in frontend vars', async () => {
  const source = `import React from 'react';
const VITE_API_KEY = import.meta.env.VITE_STRIPE_KEY || 'your-api-key-here';
export function App() { return <div>hi</div>; }
`;
  const files = [{ path: 'app/components/App.jsx', content: source }];
  const findings = await runSecrets(buildSecretsContext(files));
  const secretFindings = findings.filter((f) => f.title === 'Frontend secret exposed in client bundle');
  assert.equal(secretFindings.length, 0);
});

test('secrets agent does not flag backend .js files for frontend secrets', async () => {
  const source = `const VITE_API_KEY = 'sk_live_abc123';
module.exports = { VITE_API_KEY };
`;
  const files = [{ path: 'server.js', content: source }];
  const findings = await runSecrets(buildSecretsContext(files));
  const secretFindings = findings.filter((f) => f.title === 'Frontend secret exposed in client bundle');
  assert.equal(secretFindings.length, 0);
});

test('auth agent detects client-side-only auth decisions', async () => {
  const source = `import React from 'react';
export function AdminDashboard({ user }) {
  if (user && user.isAdmin) {
    return <div>Admin panel</div>;
  }
  return <div>Access denied</div>;
}
`;
  const files = [{ path: 'app/components/AdminDashboard.jsx', content: source }];
  const findings = await runAuth(buildAuthContext(files));
  const authFindings = findings.filter((f) => f.title === 'Client-side-only authentication decision');
  assert.equal(authFindings.length, 1);
  assert.equal(authFindings[0].cwe, 'CWE-285');
  assert.equal(authFindings[0].file, 'app/components/AdminDashboard.jsx');
});

test('auth agent detects client-side role checks', async () => {
  const source = `import React from 'react';
export function UserProfile({ currentUser }) {
  const isAdmin = currentUser.role === 'admin';
  if (isAdmin) {
    return <div>Admin settings</div>;
  }
  return <div>User settings</div>;
}
`;
  const files = [{ path: 'app/components/UserProfile.jsx', content: source }];
  const findings = await runAuth(buildAuthContext(files));
  const authFindings = findings.filter((f) => f.title === 'Client-side-only authentication decision');
  assert.ok(authFindings.length >= 1, 'should detect client-side role check');
});

test('auth agent does not flag non-frontend files for client-side auth', async () => {
  const source = `const isAdmin = user.role === 'admin';
module.exports = { isAdmin };
`;
  const files = [{ path: 'server.js', content: source }];
  const findings = await runAuth(buildAuthContext(files));
  const authFindings = findings.filter((f) => f.title === 'Client-side-only authentication decision');
  assert.equal(authFindings.length, 0);
});
