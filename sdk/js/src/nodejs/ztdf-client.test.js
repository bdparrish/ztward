import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, privateDecrypt, constants } from 'node:crypto';
import { encryptDekToServiceKey } from './ztdf-client.js';

test('encryptDekToServiceKey produces RSA-OAEP-SHA256 the service key can decrypt', () => {
  const { publicKey, privateKey } = generateKeyPairSync('rsa', {
    modulusLength: 2048,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });
  const dek = Buffer.alloc(32, 7);
  const blob = encryptDekToServiceKey(publicKey, 'KEY_TYPE_RSA_2048', dek);
  assert.ok(!Buffer.from(blob).includes(dek), 'DEK must not appear in the clear');
  const back = privateDecrypt(
    { key: privateKey, padding: constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' },
    Buffer.from(blob)
  );
  assert.deepEqual(back, dek);
  assert.throws(() => encryptDekToServiceKey(publicKey, 'KEY_TYPE_ECC_P256', dek), /RSA only/);
});
