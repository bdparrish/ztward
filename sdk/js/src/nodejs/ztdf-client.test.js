import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, privateDecrypt, publicEncrypt, createCipheriv, createHmac, constants } from 'node:crypto';
import { mkdtemp, readdir, readFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { Readable } from 'node:stream';
import { encryptDekToServiceKey, ZtdfClient } from './ztdf-client.js';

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

test('unwrapFile leaves no plaintext behind when the GCM tag does not verify', async () => {
  const { publicKey, privateKey } = generateKeyPairSync('rsa', {
    modulusLength: 2048,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });
  const dek = Buffer.alloc(32, 7);
  const iv = Buffer.alloc(12, 1);
  const cipher = createCipheriv('aes-256-gcm', dek, iv);
  const sealed = Buffer.concat([cipher.update(Buffer.alloc(200000, 'a')), cipher.final(), cipher.getAuthTag()]);
  const wrappedKey = publicEncrypt(
    { key: publicKey, padding: constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' }, dek
  ).toString('base64');
  const method = { algorithm: 'AES-256-GCM', iv: iv.toString('base64') };
  const policyBinding = { alg: 'HS256', hash: createHmac('sha256', dek).update('').digest('base64') };
  const manifest = JSON.stringify({ encryptionInformation: { keyAccess: [{ wrappedKey, policyBinding }], method } });
  const unbound = JSON.stringify({ encryptionInformation: { keyAccess: [{ wrappedKey }], method } });

  const dir = await mkdtemp(path.join(tmpdir(), 'ztdf-'));
  const run = (payload, name, manifestJson = manifest) => ZtdfClient.prototype.unwrapFile.call({
    currentKeyPair: { privateKey },
    _log() {},
    _readZipEntryBuffer: async () => Buffer.from(manifestJson),
    _openZipEntryStream: async () => Readable.from([payload]),
    _decryptPayloadStream: ZtdfClient.prototype._decryptPayloadStream,
  }, 'unused.ztdf', path.join(dir, name));

  await run(sealed, 'good.txt');
  assert.equal((await readFile(path.join(dir, 'good.txt'))).length, 200000);

  const tampered = Buffer.from(sealed);
  tampered[tampered.length - 1] ^= 1;
  await assert.rejects(run(tampered, 'bad.txt'));
  // The manifest is unsigned: stripping the policy binding must not skip the check.
  await assert.rejects(run(sealed, 'unbound.txt', unbound), /Policy binding/);
  assert.deepEqual(await readdir(dir), ['good.txt']);
});
