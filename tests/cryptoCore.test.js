'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');

const { createConfig } = require('../src/config');
const {
  InvalidPasswordError,
  TamperDetectedError,
  generateUserKeyBundle,
  unlockUserKeys,
  rewrapPrivateKeys,
  encryptFileRecord,
  verifyAndDecryptFile,
} = require('../src/cryptoCore');

function testConfig() {
  return createConfig({ scryptN: 2 ** 10, scryptR: 8, scryptP: 1 });
}

function flipByte(buf, idx = 0) {
  const copy = Buffer.from(buf);
  copy[idx] ^= 0x01;
  return copy;
}

test('private keys are encrypted and password is never stored', async () => {
  const cfg = testConfig();
  const pw = 'StrongPrivacyPassphrase1!';
  const bundle = await generateUserKeyBundle('daksh', pw, cfg);

  assert.equal(bundle.kdfName, 'scrypt');
  assert.equal(bundle.rsaPrivCt.includes(Buffer.from(pw)), false);
  assert.equal(bundle.edPrivCt.includes(Buffer.from(pw)), false);

  const keys = await unlockUserKeys('daksh', pw, bundle, cfg.scryptMaxMem);
  assert.ok(keys.rsaPrivateKey);
  assert.ok(keys.edPrivateKey);
});

test('wrong password and swapped username are rejected', async () => {
  const cfg = testConfig();
  const bundle = await generateUserKeyBundle('alice', 'AlicePassword123!', cfg);

  await assert.rejects(
    () => unlockUserKeys('alice', 'WrongPassword999!', bundle, cfg.scryptMaxMem),
    InvalidPasswordError
  );
  await assert.rejects(
    () => unlockUserKeys('mallory', 'AlicePassword123!', bundle, cfg.scryptMaxMem),
    InvalidPasswordError
  );
});

test('round-trip recovery works for empty, text, unicode filename, and large binary files', async () => {
  const cfg = testConfig();
  const bundle = await generateUserKeyBundle('daksh', 'VaultSecretPass123!', cfg);
  const keys = await unlockUserKeys('daksh', 'VaultSecretPass123!', bundle, cfg.scryptMaxMem);

  const cases = [
    { name: 'empty.txt', mime: 'text/plain', data: Buffer.alloc(0) },
    { name: 'id_notes.txt', mime: 'text/plain', data: Buffer.from('Private document text') },
    { name: 'मार्कशीट_2026.pdf', mime: 'application/pdf', data: crypto.randomBytes(64 * 1024) },
    { name: 'archive.bin', mime: 'application/octet-stream', data: crypto.randomBytes(1024 * 1024) },
  ];

  for (const item of cases) {
    const fileId = crypto.randomBytes(16).toString('hex');
    const { record, ciphertextBlob } = encryptFileRecord({
      fileId,
      userId: 1,
      filename: item.name,
      contentType: item.mime,
      plaintext: item.data,
      keys,
      config: cfg,
    });

    assert.equal(record.wrappedKey.length, 384); // RSA-3072
    assert.equal(record.signature.length, 64); // Ed25519
    assert.equal(record.metaCiphertext.includes(Buffer.from(item.name)), false);

    const { plaintext, metadata } = verifyAndDecryptFile(record, ciphertextBlob, keys);
    assert.deepEqual(plaintext, item.data);
    assert.equal(metadata.filename, item.name);
    assert.equal(metadata.contentType, item.mime);
    assert.equal(metadata.originalSize, item.data.length);
  }
});

test('tampering in any stored field is detected and refused', async () => {
  const cfg = testConfig();
  const bundle = await generateUserKeyBundle('daksh', 'TamperCheckPass123!', cfg);
  const keys = await unlockUserKeys('daksh', 'TamperCheckPass123!', bundle, cfg.scryptMaxMem);

  const { record, ciphertextBlob } = encryptFileRecord({
    fileId: crypto.randomBytes(16).toString('hex'),
    userId: 7,
    filename: 'statement.pdf',
    contentType: 'application/pdf',
    plaintext: Buffer.from('Confidential bank balance'),
    keys,
    config: cfg,
  });

  const alteredBlob = flipByte(ciphertextBlob, 2);
  const alteredHash = crypto.createHash('sha256').update(alteredBlob).digest();

  const tamperCases = [
    ['blob byte flipped', record, alteredBlob],
    ['blob + digest altered', { ...record, cipherSha256: alteredHash }, alteredBlob],
    ['blob truncated', record, ciphertextBlob.subarray(0, ciphertextBlob.length - 1)],
    ['signature altered', { ...record, signature: flipByte(record.signature, 3) }, ciphertextBlob],
    ['wrapped key altered', { ...record, wrappedKey: flipByte(record.wrappedKey, 10) }, ciphertextBlob],
    ['content nonce altered', { ...record, contentNonce: flipByte(record.contentNonce, 0) }, ciphertextBlob],
    ['meta nonce altered', { ...record, metaNonce: flipByte(record.metaNonce, 0) }, ciphertextBlob],
    ['meta ciphertext altered', { ...record, metaCiphertext: flipByte(record.metaCiphertext, 1) }, ciphertextBlob],
    ['owner changed', { ...record, userId: 8 }, ciphertextBlob],
    ['timestamp changed', { ...record, createdAt: '2020-01-01T00:00:00Z' }, ciphertextBlob],
    ['fileId changed', { ...record, fileId: crypto.randomBytes(16).toString('hex') }, ciphertextBlob],
  ];

  for (const [label, rec, blob] of tamperCases) {
    assert.throws(
      () => verifyAndDecryptFile(rec, blob, keys),
      TamperDetectedError,
      `Expected tamper error for: ${label}`
    );
  }
});

test('other users cannot decrypt a record', async () => {
  const cfg = testConfig();
  const aliceKeys = await unlockUserKeys(
    'alice',
    'AliceStrongPass1!',
    await generateUserKeyBundle('alice', 'AliceStrongPass1!', cfg),
    cfg.scryptMaxMem
  );
  const bobKeys = await unlockUserKeys(
    'bob',
    'BobStrongPass123!',
    await generateUserKeyBundle('bob', 'BobStrongPass123!', cfg),
    cfg.scryptMaxMem
  );

  const { record, ciphertextBlob } = encryptFileRecord({
    fileId: crypto.randomBytes(16).toString('hex'),
    userId: 1,
    filename: 'secret.txt',
    contentType: 'text/plain',
    plaintext: Buffer.from('Only for Alice'),
    keys: aliceKeys,
    config: cfg,
  });

  assert.throws(() => verifyAndDecryptFile(record, ciphertextBlob, bobKeys), TamperDetectedError);
});

test('password change preserves stored files without re-encryption', async () => {
  const cfg = testConfig();
  const oldPw = 'OldPassword12345!';
  const newPw = 'NewPassword67890!';
  const bundle = await generateUserKeyBundle('daksh', oldPw, cfg);
  const keys = await unlockUserKeys('daksh', oldPw, bundle, cfg.scryptMaxMem);

  const original = Buffer.from('Degree certificate bytes');
  const { record, ciphertextBlob } = encryptFileRecord({
    fileId: crypto.randomBytes(16).toString('hex'),
    userId: 1,
    filename: 'degree.pdf',
    contentType: 'application/pdf',
    plaintext: original,
    keys,
    config: cfg,
  });

  const updatedBundle = await rewrapPrivateKeys('daksh', keys, newPw, cfg);
  assert.notDeepEqual(updatedBundle.kdfSalt, bundle.kdfSalt);
  assert.notDeepEqual(updatedBundle.rsaPrivCt, bundle.rsaPrivCt);
  assert.deepEqual(updatedBundle.rsaPublicPem, bundle.rsaPublicPem);

  await assert.rejects(
    () => unlockUserKeys('daksh', oldPw, updatedBundle, cfg.scryptMaxMem),
    InvalidPasswordError
  );

  const reunlocked = await unlockUserKeys('daksh', newPw, updatedBundle, cfg.scryptMaxMem);
  const { plaintext, metadata } = verifyAndDecryptFile(record, ciphertextBlob, reunlocked);
  assert.deepEqual(plaintext, original);
  assert.equal(metadata.filename, 'degree.pdf');
});
