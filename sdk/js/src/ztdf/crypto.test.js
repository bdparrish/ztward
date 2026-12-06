import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import {
  policyBindingHash, decryptSegmentedPayload, decryptPayload,
  calculatePolicyBinding, verifyPolicyBinding,
} from './crypto.js';

test('policyBindingHash reads both manifest forms', () => {
  assert.equal(policyBindingHash({ policyBinding: { alg: 'HS256', hash: 'abc=' } }), 'abc=');
  assert.equal(policyBindingHash({ policyBinding: 'abc=' }), 'abc=');
  assert.equal(policyBindingHash({}), '');
  assert.equal(policyBindingHash(undefined), '');
});

// A three-segment file written by the Go client ("abc", one byte per segment).
const vector = {
  dek: new Uint8Array(32).fill(7),
  nonce: Buffer.from('bURWkPmbflOlN7F1', 'base64'),
  payload: Buffer.from('PKU2h4oNFwitH1UwNjuFdAQaKWti7rH3kuaU2hqIAua4zCKGhqO0iTB9SGA4jKwIo6zV', 'base64'),
  root: 'hycP1EOq5L0q38R0z+JnHjczFOHQyFfrbCiYJ7NAND8=',
  segments: [
    's7uquOWqIL1IA75aBAvpusGeQn1+UPEHuUI5zccCQJ0=',
    'ZXUY9e/eWgcv6MvmUKJKw8+CSzM4mGLPPD253S3kqFo=',
    'SfypDsCTeQcuTwULl28rIRelG8DyV+zVh1DIgw7rUhU=',
  ].map((hash) => ({ hash, segmentSize: 1, encryptedSegmentSize: 17 })),
};
const sha256Base64 = (data) => createHash('sha256').update(data).digest('base64');

test('segmented payload: keyed root signature detects truncation', async () => {
  const { dek, nonce, payload, root, segments } = vector;
  const open = (p, segs, sig, legacy) => decryptSegmentedPayload(new Uint8Array(p), dek, new Uint8Array(nonce), segs, sig, legacy);

  assert.equal(Buffer.from(await open(payload, segments, root)).toString(), 'abc');

  // Two segments kept; the attacker can recompute an unkeyed hash but not the keyed one.
  const cut = payload.subarray(0, 34);
  for (const sig of [root, sha256Base64(cut), undefined]) {
    await assert.rejects(open(cut, segments.slice(0, 2), sig), /root signature/);
  }

  // The manifest is unsigned: an attacker can relabel the file as a single blob
  // and offer the first segment with its nonce as the IV.
  const firstNonce = new Uint8Array(nonce);
  firstNonce.fill(0, 8);
  await assert.rejects(decryptPayload(new Uint8Array(payload.subarray(0, 17)), dek, firstNonce));

  // Files from before the change open only with the opt-in.
  await assert.rejects(open(payload, segments, sha256Base64(payload)), /root signature/);
  assert.equal(Buffer.from(await open(payload, segments, sha256Base64(payload), true)).toString(), 'abc');
});

test('verifyPolicyBinding rejects a missing or wrong binding', async () => {
  const dek = new Uint8Array(32).fill(7);
  const binding = await calculatePolicyBinding(dek, 'cG9saWN5');
  assert.equal(await verifyPolicyBinding(dek, 'cG9saWN5', binding), true);
  assert.equal(await verifyPolicyBinding(dek, 'b3RoZXI=', binding), false);
  assert.equal(await verifyPolicyBinding(dek, 'cG9saWN5', ''), false);
  assert.equal(await verifyPolicyBinding(dek, undefined, undefined), false);
});
