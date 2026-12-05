import test from 'node:test';
import assert from 'node:assert/strict';
import { policyBindingHash } from './crypto.js';

test('policyBindingHash reads both manifest forms', () => {
  assert.equal(policyBindingHash({ policyBinding: { alg: 'HS256', hash: 'abc=' } }), 'abc=');
  assert.equal(policyBindingHash({ policyBinding: 'abc=' }), 'abc=');
  assert.equal(policyBindingHash({}), '');
  assert.equal(policyBindingHash(undefined), '');
});
