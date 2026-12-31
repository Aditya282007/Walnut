import assert from 'node:assert/strict';
import test from 'node:test';
import { isEstablishedPackage } from '../agents/dependency.js';
import { similarPopular } from '../scanners/npm-registry.js';

test('isEstablishedPackage protects well-adopted packages from typosquat false positives', () => {
  assert.equal(isEstablishedPackage({ downloads: 6_000_000, ageDays: 4000 }), true);
  assert.equal(isEstablishedPackage({ downloads: 120, ageDays: 30 }), false);
  assert.equal(isEstablishedPackage({ downloads: null, ageDays: 5000 }), true);
  assert.equal(isEstablishedPackage({ downloads: null, ageDays: 100 }), false);
  assert.equal(isEstablishedPackage(null), false);
});

test('similarPopular still identifies genuine near-miss names', () => {
  const loadsh = similarPopular('loadsh');
  assert.equal(loadsh.popular, 'lodash');
  assert.equal(loadsh.distance, 2);
  assert.equal(similarPopular('lodash'), null);
  assert.equal(similarPopular('@scope/package'), null);
});
