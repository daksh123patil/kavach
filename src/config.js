'use strict';

const path = require('node:path');
const crypto = require('node:crypto');
const dotenv = require('dotenv');

const BASE_DIR = path.resolve(__dirname, '..');
dotenv.config({ path: path.join(BASE_DIR, '.env') });

function toInt(value, fallback) {
  const parsed = Number.parseInt(value, 10);
  return Number.isFinite(parsed) ? parsed : fallback;
}

function createConfig(overrides = {}) {
  const dataDir = path.resolve(overrides.dataDir || path.join(BASE_DIR, 'data'));
  return Object.freeze({
    baseDir: BASE_DIR,
    dataDir,
    blobsDir: path.join(dataDir, 'blobs'),

    // Web server
    host: overrides.host || process.env.HOST || (process.env.PORT ? '0.0.0.0' : '127.0.0.1'),
    port: overrides.port ?? toInt(process.env.PORT, 3000),
    trustProxy:
      overrides.trustProxy ?? String(process.env.TRUST_PROXY).toLowerCase() === 'true',
    storageBackend:
      (overrides.storageBackend || process.env.STORAGE_BACKEND || 'disk').toLowerCase() === 'mysql'
        ? 'mysql'
        : 'disk',
    sessionSecret:
      overrides.sessionSecret ||
      (process.env.SESSION_SECRET && process.env.SESSION_SECRET.trim()) ||
      crypto.randomBytes(32).toString('hex'),
    cookieSecure:
      overrides.cookieSecure ?? String(process.env.COOKIE_SECURE).toLowerCase() === 'true',

    // MySQL settings (supports MYSQL_URL for Railway/cloud hosts, or individual MYSQL_* vars)
    mysql: (() => {
      let urlHost = null;
      let urlPort = null;
      let urlUser = null;
      let urlPassword = null;
      let urlDb = null;
      const mysqlUrl = process.env.MYSQL_URL || process.env.DATABASE_URL || '';
      if (mysqlUrl && mysqlUrl.startsWith('mysql')) {
        try {
          const parsed = new URL(mysqlUrl);
          urlHost = parsed.hostname;
          urlPort = parsed.port ? toInt(parsed.port, 3306) : 3306;
          urlUser = decodeURIComponent(parsed.username);
          urlPassword = decodeURIComponent(parsed.password);
          urlDb = parsed.pathname ? parsed.pathname.replace(/^\//, '') : '';
        } catch {
          // Ignore malformed URL and fall back to MYSQL_* vars
        }
      }

      const host = process.env.MYSQL_HOST || urlHost || 'localhost';
      const isLocal = host === 'localhost' || host === '127.0.0.1' || host === '::1';
      const envRetrieval = process.env.MYSQL_ALLOW_PUBLIC_KEY_RETRIEVAL;
      const allowPublicKeyRetrieval =
        envRetrieval !== undefined && envRetrieval !== ''
          ? String(envRetrieval).toLowerCase() === 'true'
          : isLocal;
      const envSsl = process.env.MYSQL_SSL;
      const ssl =
        envSsl !== undefined && envSsl !== ''
          ? String(envSsl).toLowerCase() === 'true'
          : !isLocal && Boolean(process.env.MYSQL_URL || process.env.DATABASE_URL);
      return Object.freeze({
        host,
        port: toInt(process.env.MYSQL_PORT, urlPort || 3306),
        user: process.env.MYSQL_USER || urlUser || 'root',
        password: process.env.MYSQL_PASSWORD || urlPassword || '',
        database: process.env.MYSQL_DATABASE || urlDb || 'secure_file_vault',
        allowPublicKeyRetrieval,
        ssl,
        ...(overrides.mysql || {}),
      });
    })(),

    // Security policy
    minPasswordLength: overrides.minPasswordLength ?? 10,
    maxPasswordLength: overrides.maxPasswordLength ?? 1024,
    maxFileSizeBytes: overrides.maxFileSizeBytes ?? 25 * 1024 * 1024, // 25 MB
    sessionTimeoutSeconds: overrides.sessionTimeoutSeconds ?? 600, // 10 minutes inactivity
    sessionCookieName: 'sfv_session',
    anonCsrfCookieName: 'sfv_csrf',

    // Failed login protection
    maxFailedLogins: overrides.maxFailedLogins ?? 5,
    failedLoginWindowSeconds: overrides.failedLoginWindowSeconds ?? 900, // 15 min
    lockoutDurationSeconds: overrides.lockoutDurationSeconds ?? 300, // 5 min

    // scrypt KDF (RFC 7914)
    scryptN: overrides.scryptN ?? 2 ** 15, // 32,768 (~32 MB RAM)
    scryptR: overrides.scryptR ?? 8,
    scryptP: overrides.scryptP ?? 1,
    scryptSaltBytes: 16,
    scryptKeyBytes: 32,
    scryptMaxMem: overrides.scryptMaxMem ?? 64 * 1024 * 1024,

    // Asymmetric & symmetric parameters
    rsaKeyBits: 3072,
    aesKeyBytes: 32,
    gcmNonceBytes: 12,
    gcmTagBytes: 16,
    recordVersion: '1',
  });
}

module.exports = { BASE_DIR, createConfig };
