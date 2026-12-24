'use strict';

/**
 * Cryptographic core for Kavach (Hybrid Encrypted File Vault).
 * Uses only Node.js built-in OpenSSL-backed primitives (no custom algorithms):
 *  - scrypt (RFC 7914) for password-based key derivation (KEK)
 *  - RSA-3072 with OAEP-SHA256 (RFC 8017) for wrapping per-file AES keys
 *  - AES-256-GCM (NIST SP 800-38D) for file contents, filenames/metadata, and private keys
 *  - Ed25519 (RFC 8032) for signing and verifying stored file records
 */

const crypto = require('node:crypto');
const fs = require('node:fs');

class VaultCryptoError extends Error {
  constructor(message) {
    super(message);
    this.name = 'VaultCryptoError';
  }
}

class InvalidPasswordError extends VaultCryptoError {
  constructor(message = 'Your password did not match this account.') {
    super(message);
    this.name = 'InvalidPasswordError';
  }
}

class TamperDetectedError extends VaultCryptoError {
  constructor(message = 'This file appears modified and cannot be opened safely.') {
    super(message);
    this.name = 'TamperDetectedError';
  }
}

function utcNowIso() {
  return new Date().toISOString().replace(/\.\d{3}Z$/, 'Z');
}

function encodeFields(...parts) {
  const chunks = [];
  for (const part of parts) {
    const raw = Buffer.isBuffer(part) ? part : Buffer.from(String(part), 'utf8');
    const len = Buffer.allocUnsafe(4);
    len.writeUInt32BE(raw.length, 0);
    chunks.push(len, raw);
  }
  return Buffer.concat(chunks);
}

function keyAad(usernameNorm, purpose) {
  return encodeFields(Buffer.from('SFV-KEY-V1', 'utf8'), usernameNorm, purpose);
}

function fileAad(domain, version, userId, fileId) {
  return encodeFields(Buffer.from(domain, 'utf8'), version, String(userId), fileId);
}

function deriveKek(password, salt, { n, r, p, length = 32, maxmem = 64 * 1024 * 1024 }) {
  return new Promise((resolve, reject) => {
    crypto.scrypt(
      Buffer.from(password, 'utf8'),
      salt,
      length,
      { N: n, r, p, maxmem },
      (err, derivedKey) => {
        if (err) return reject(err);
        resolve(derivedKey);
      }
    );
  });
}

function encryptAesGcm(key, plaintext, aad, nonceBytes = 12) {
  const nonce = crypto.randomBytes(nonceBytes);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, nonce, { authTagLength: 16 });
  cipher.setAAD(aad);
  const ct = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const tag = cipher.getAuthTag();
  return { nonce, ciphertext: Buffer.concat([ct, tag]) };
}

function decryptAesGcm(key, nonce, ciphertextWithTag, aad, ErrorClass = TamperDetectedError, errMsg) {
  if (!Buffer.isBuffer(ciphertextWithTag) || ciphertextWithTag.length < 16) {
    throw new ErrorClass(errMsg || 'Encrypted data is damaged or incomplete.');
  }
  try {
    const ct = ciphertextWithTag.subarray(0, ciphertextWithTag.length - 16);
    const tag = ciphertextWithTag.subarray(ciphertextWithTag.length - 16);
    const decipher = crypto.createDecipheriv('aes-256-gcm', key, nonce, { authTagLength: 16 });
    decipher.setAAD(aad);
    decipher.setAuthTag(tag);
    return Buffer.concat([decipher.update(ct), decipher.final()]);
  } catch {
    throw new ErrorClass(errMsg || 'Encrypted data failed its safety check.');
  }
}

function generateRsaAndEd25519(rsaKeyBits = 3072) {
  const rsaPair = crypto.generateKeyPairSync('rsa', {
    modulusLength: rsaKeyBits,
    publicExponent: 0x10001,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'der' },
  });
  const edPair = crypto.generateKeyPairSync('ed25519', {
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'der' },
  });
  return {
    rsaPublicPem: Buffer.from(rsaPair.publicKey, 'utf8'),
    rsaPrivateDer: rsaPair.privateKey,
    edPublicPem: Buffer.from(edPair.publicKey, 'utf8'),
    edPrivateDer: edPair.privateKey,
  };
}

async function generateUserKeyBundle(usernameNorm, password, config) {
  const pair = generateRsaAndEd25519(config.rsaKeyBits);
  const salt = crypto.randomBytes(config.scryptSaltBytes);
  const kek = await deriveKek(password, salt, {
    n: config.scryptN,
    r: config.scryptR,
    p: config.scryptP,
    length: config.scryptKeyBytes,
    maxmem: config.scryptMaxMem,
  });

  const rsaEnc = encryptAesGcm(
    kek,
    pair.rsaPrivateDer,
    keyAad(usernameNorm, 'rsa_private'),
    config.gcmNonceBytes
  );
  const edEnc = encryptAesGcm(
    kek,
    pair.edPrivateDer,
    keyAad(usernameNorm, 'ed25519_private'),
    config.gcmNonceBytes
  );

  // Wipe temporary raw KEK buffer
  kek.fill(0);

  return {
    kdfName: 'scrypt',
    kdfSalt: salt,
    kdfN: config.scryptN,
    kdfR: config.scryptR,
    kdfP: config.scryptP,
    rsaPublicPem: pair.rsaPublicPem,
    rsaPrivNonce: rsaEnc.nonce,
    rsaPrivCt: rsaEnc.ciphertext,
    edPublicPem: pair.edPublicPem,
    edPrivNonce: edEnc.nonce,
    edPrivCt: edEnc.ciphertext,
  };
}

async function unlockUserKeys(usernameNorm, password, bundle, maxmem = 64 * 1024 * 1024) {
  if (bundle.kdfName !== 'scrypt') {
    throw new VaultCryptoError(`Unsupported key protection method: ${bundle.kdfName}`);
  }

  const kek = await deriveKek(password, bundle.kdfSalt, {
    n: bundle.kdfN,
    r: bundle.kdfR,
    p: bundle.kdfP,
    length: 32,
    maxmem,
  });

  let rsaPrivDer;
  let edPrivDer;
  try {
    rsaPrivDer = decryptAesGcm(
      kek,
      bundle.rsaPrivNonce,
      bundle.rsaPrivCt,
      keyAad(usernameNorm, 'rsa_private'),
      InvalidPasswordError,
      'Incorrect password or damaged account lock.'
    );
    edPrivDer = decryptAesGcm(
      kek,
      bundle.edPrivNonce,
      bundle.edPrivCt,
      keyAad(usernameNorm, 'ed25519_private'),
      InvalidPasswordError,
      'Incorrect password or damaged account lock.'
    );
  } finally {
    kek.fill(0);
  }

  try {
    const rsaPrivateKey = crypto.createPrivateKey({
      key: rsaPrivDer,
      format: 'der',
      type: 'pkcs8',
    });
    const edPrivateKey = crypto.createPrivateKey({
      key: edPrivDer,
      format: 'der',
      type: 'pkcs8',
    });
    const rsaPublicKey = crypto.createPublicKey({
      key: bundle.rsaPublicPem,
      format: 'pem',
      type: 'spki',
    });
    const edPublicKey = crypto.createPublicKey({
      key: bundle.edPublicPem,
      format: 'pem',
      type: 'spki',
    });
    return { rsaPrivateKey, rsaPublicKey, edPrivateKey, edPublicKey };
  } catch {
    throw new VaultCryptoError('Stored account keys could not be loaded.');
  }
}

async function rewrapPrivateKeys(usernameNorm, unlockedKeys, newPassword, config) {
  const rsaPublicPem = unlockedKeys.rsaPublicKey.export({ type: 'spki', format: 'pem' });
  const edPublicPem = unlockedKeys.edPublicKey.export({ type: 'spki', format: 'pem' });
  const rsaPrivDer = unlockedKeys.rsaPrivateKey.export({ type: 'pkcs8', format: 'der' });
  const edPrivDer = unlockedKeys.edPrivateKey.export({ type: 'pkcs8', format: 'der' });

  const salt = crypto.randomBytes(config.scryptSaltBytes);
  const kek = await deriveKek(newPassword, salt, {
    n: config.scryptN,
    r: config.scryptR,
    p: config.scryptP,
    length: config.scryptKeyBytes,
    maxmem: config.scryptMaxMem,
  });

  const rsaEnc = encryptAesGcm(
    kek,
    rsaPrivDer,
    keyAad(usernameNorm, 'rsa_private'),
    config.gcmNonceBytes
  );
  const edEnc = encryptAesGcm(
    kek,
    edPrivDer,
    keyAad(usernameNorm, 'ed25519_private'),
    config.gcmNonceBytes
  );

  kek.fill(0);

  return {
    kdfName: 'scrypt',
    kdfSalt: salt,
    kdfN: config.scryptN,
    kdfR: config.scryptR,
    kdfP: config.scryptP,
    rsaPublicPem: Buffer.from(rsaPublicPem, 'utf8'),
    rsaPrivNonce: rsaEnc.nonce,
    rsaPrivCt: rsaEnc.ciphertext,
    edPublicPem: Buffer.from(edPublicPem, 'utf8'),
    edPrivNonce: edEnc.nonce,
    edPrivCt: edEnc.ciphertext,
  };
}

function buildRecordManifest(record) {
  return encodeFields(
    Buffer.from('SFV-REC-V1', 'utf8'),
    record.version,
    record.fileId,
    String(record.userId),
    record.createdAt,
    String(record.cipherSize),
    record.cipherSha256,
    record.contentNonce,
    record.metaNonce,
    record.metaCiphertext,
    record.wrappedKey
  );
}

function encryptFileRecord({
  fileId,
  userId,
  filename,
  contentType,
  plaintext,
  keys,
  config,
  createdAt = utcNowIso(),
}) {
  const version = config.recordVersion;
  const dek = crypto.randomBytes(config.aesKeyBytes);

  const contentEnc = encryptAesGcm(
    dek,
    plaintext,
    fileAad('SFV-DATA-V1', version, userId, fileId),
    config.gcmNonceBytes
  );

  const metaJson = Buffer.from(
    JSON.stringify({
      filename,
      content_type: contentType || 'application/octet-stream',
      original_size: plaintext.length,
    }),
    'utf8'
  );

  const metaEnc = encryptAesGcm(
    dek,
    metaJson,
    fileAad('SFV-META-V1', version, userId, fileId),
    config.gcmNonceBytes
  );

  const wrappedKey = crypto.publicEncrypt(
    {
      key: keys.rsaPublicKey,
      padding: crypto.constants.RSA_PKCS1_OAEP_PADDING,
      oaepHash: 'sha256',
    },
    dek
  );

  dek.fill(0);

  const cipherSize = contentEnc.ciphertext.length;
  const cipherSha256 = crypto.createHash('sha256').update(contentEnc.ciphertext).digest();

  const recordBase = {
    fileId,
    userId: Number(userId),
    version,
    cipherSize,
    cipherSha256,
    contentNonce: contentEnc.nonce,
    metaNonce: metaEnc.nonce,
    metaCiphertext: metaEnc.ciphertext,
    wrappedKey,
    createdAt,
  };

  const manifest = buildRecordManifest(recordBase);
  const signature = crypto.sign(null, manifest, keys.edPrivateKey);

  return {
    record: { ...recordBase, signature },
    ciphertextBlob: contentEnc.ciphertext,
  };
}

function verifyRecordSignature(record, actualCipherSize, actualCipherSha256, edPublicKey) {
  if (Number(actualCipherSize) !== Number(record.cipherSize)) {
    throw new TamperDetectedError('This file size changed after it was saved.');
  }
  if (
    !Buffer.isBuffer(actualCipherSha256) ||
    actualCipherSha256.length !== record.cipherSha256.length ||
    !crypto.timingSafeEqual(actualCipherSha256, record.cipherSha256)
  ) {
    throw new TamperDetectedError('This file was altered after it was locked.');
  }

  const manifest = buildRecordManifest({
    ...record,
    cipherSize: actualCipherSize,
    cipherSha256: actualCipherSha256,
  });

  const ok = crypto.verify(null, manifest, edPublicKey, record.signature);
  if (!ok) {
    throw new TamperDetectedError('The digital seal (Ed25519 signature) is no longer valid.');
  }
}

function unwrapDek(record, rsaPrivateKey) {
  let dek;
  try {
    dek = crypto.privateDecrypt(
      {
        key: rsaPrivateKey,
        padding: crypto.constants.RSA_PKCS1_OAEP_PADDING,
        oaepHash: 'sha256',
      },
      record.wrappedKey
    );
  } catch {
    throw new TamperDetectedError('Could not unlock this file key (it may have been altered).');
  }
  if (dek.length !== 32) {
    throw new TamperDetectedError('Unlocked file key has an unexpected length.');
  }
  return dek;
}

function decryptMetadata(record, dek) {
  const raw = decryptAesGcm(
    dek,
    record.metaNonce,
    record.metaCiphertext,
    fileAad('SFV-META-V1', record.version, record.userId, record.fileId),
    TamperDetectedError,
    'The encrypted filename and details failed their safety check.'
  );

  let parsed;
  try {
    parsed = JSON.parse(raw.toString('utf8'));
  } catch {
    throw new TamperDetectedError('Decrypted file details are unreadable.');
  }

  if (
    !parsed ||
    typeof parsed.filename !== 'string' ||
    typeof parsed.content_type !== 'string' ||
    typeof parsed.original_size !== 'number' ||
    parsed.original_size < 0
  ) {
    throw new TamperDetectedError('Decrypted file details are invalid.');
  }

  return {
    filename: parsed.filename,
    contentType: parsed.content_type,
    originalSize: parsed.original_size,
  };
}

function verifyAndDecryptMetadata(record, actualCipherSize, actualCipherSha256, keys) {
  verifyRecordSignature(record, actualCipherSize, actualCipherSha256, keys.edPublicKey);
  const dek = unwrapDek(record, keys.rsaPrivateKey);
  try {
    return decryptMetadata(record, dek);
  } finally {
    dek.fill(0);
  }
}

function verifyAndDecryptFile(record, ciphertextBlob, keys) {
  const actualSize = ciphertextBlob.length;
  const actualSha256 = crypto.createHash('sha256').update(ciphertextBlob).digest();

  verifyRecordSignature(record, actualSize, actualSha256, keys.edPublicKey);
  const dek = unwrapDek(record, keys.rsaPrivateKey);
  try {
    const metadata = decryptMetadata(record, dek);
    const plaintext = decryptAesGcm(
      dek,
      record.contentNonce,
      ciphertextBlob,
      fileAad('SFV-DATA-V1', record.version, record.userId, record.fileId),
      TamperDetectedError,
      'The encrypted file contents failed their safety check.'
    );
    if (plaintext.length !== metadata.originalSize) {
      throw new TamperDetectedError('File size does not match the original locked record.');
    }
    return { plaintext, metadata };
  } finally {
    dek.fill(0);
  }
}

function hashFileStream(filePath) {
  return new Promise((resolve, reject) => {
    const hash = crypto.createHash('sha256');
    let total = 0;
    const stream = fs.createReadStream(filePath);
    stream.on('data', (chunk) => {
      total += chunk.length;
      hash.update(chunk);
    });
    stream.on('error', reject);
    stream.on('end', () => {
      resolve({ size: total, sha256: hash.digest() });
    });
  });
}

module.exports = {
  VaultCryptoError,
  InvalidPasswordError,
  TamperDetectedError,
  utcNowIso,
  deriveKek,
  generateUserKeyBundle,
  unlockUserKeys,
  rewrapPrivateKeys,
  buildRecordManifest,
  encryptFileRecord,
  verifyRecordSignature,
  verifyAndDecryptMetadata,
  verifyAndDecryptFile,
  hashFileStream,
};
