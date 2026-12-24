'use strict';

const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const mysql = require('mysql2/promise');
const { hashFileStream } = require('./cryptoCore');

function assertValidDbIdentifier(name) {
  if (!/^[A-Za-z0-9_]+$/.test(name)) {
    throw new Error(`Invalid MySQL database name: "${name}". Use only letters, numbers, and underscores.`);
  }
  return name;
}

function toBuffer(val) {
  return Buffer.isBuffer(val) ? val : Buffer.from(val);
}

function mapUserRow(row) {
  if (!row) return null;
  return {
    id: Number(row.id),
    username: row.username,
    displayUsername: row.display_username,
    role: row.role,
    status: row.status,
    keys: {
      kdfName: row.kdf_name,
      kdfSalt: toBuffer(row.kdf_salt),
      kdfN: Number(row.kdf_n),
      kdfR: Number(row.kdf_r),
      kdfP: Number(row.kdf_p),
      rsaPublicPem: toBuffer(row.rsa_public_pem),
      rsaPrivNonce: toBuffer(row.rsa_priv_nonce),
      rsaPrivCt: toBuffer(row.rsa_priv_ct),
      edPublicPem: toBuffer(row.ed_public_pem),
      edPrivNonce: toBuffer(row.ed_priv_nonce),
      edPrivCt: toBuffer(row.ed_priv_ct),
    },
    createdAt: row.created_at,
    passwordChangedAt: row.password_changed_at,
    lastLoginAt: row.last_login_at,
  };
}

function mapFileRow(row) {
  if (!row) return null;
  return {
    blobFilename: row.blob_filename,
    record: {
      fileId: row.file_id,
      userId: Number(row.user_id),
      version: row.version,
      cipherSize: Number(row.cipher_size),
      cipherSha256: toBuffer(row.cipher_sha256),
      contentNonce: toBuffer(row.content_nonce),
      metaNonce: toBuffer(row.meta_nonce),
      metaCiphertext: toBuffer(row.meta_ciphertext),
      wrappedKey: toBuffer(row.wrapped_key),
      signature: toBuffer(row.signature),
      createdAt: row.created_at,
    },
  };
}

class VaultDatabase {
  constructor(config) {
    this.config = config;
    this.pool = null;
    if (config.storageBackend !== 'mysql') {
      fs.mkdirSync(config.dataDir, { recursive: true });
      fs.mkdirSync(config.blobsDir, { recursive: true });
    }
  }

  async init() {
    const dbName = assertValidDbIdentifier(this.config.mysql.database);
    const sslConfig = this.config.mysql.ssl ? { rejectUnauthorized: false } : undefined;

    // Ensure the target database exists before opening the pooled connection
    const bootstrap = await mysql.createConnection({
      host: this.config.mysql.host,
      port: this.config.mysql.port,
      user: this.config.mysql.user,
      password: this.config.mysql.password,
      allowPublicKeyRetrieval: this.config.mysql.allowPublicKeyRetrieval,
      ...(sslConfig ? { ssl: sslConfig } : {}),
    });
    try {
      await bootstrap.query(
        `CREATE DATABASE IF NOT EXISTS \`${dbName}\` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci`
      );
    } catch {
      // Some managed cloud MySQL plans restrict CREATE DATABASE if the DB already exists.
    } finally {
      await bootstrap.end();
    }

    this.pool = mysql.createPool({
      host: this.config.mysql.host,
      port: this.config.mysql.port,
      user: this.config.mysql.user,
      password: this.config.mysql.password,
      database: dbName,
      allowPublicKeyRetrieval: this.config.mysql.allowPublicKeyRetrieval,
      ...(sslConfig ? { ssl: sslConfig } : {}),
      waitForConnections: true,
      connectionLimit: 10,
      timezone: 'Z',
    });

    await this.pool.query(`
      CREATE TABLE IF NOT EXISTS users (
        id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
        username VARCHAR(64) NOT NULL,
        display_username VARCHAR(64) NOT NULL,
        role ENUM('user', 'admin') NOT NULL DEFAULT 'user',
        status ENUM('active', 'suspended') NOT NULL DEFAULT 'active',
        kdf_name VARCHAR(32) NOT NULL DEFAULT 'scrypt',
        kdf_salt VARBINARY(64) NOT NULL,
        kdf_n INT UNSIGNED NOT NULL,
        kdf_r INT UNSIGNED NOT NULL,
        kdf_p INT UNSIGNED NOT NULL,
        rsa_public_pem BLOB NOT NULL,
        rsa_priv_nonce VARBINARY(32) NOT NULL,
        rsa_priv_ct MEDIUMBLOB NOT NULL,
        ed_public_pem BLOB NOT NULL,
        ed_priv_nonce VARBINARY(32) NOT NULL,
        ed_priv_ct BLOB NOT NULL,
        created_at DATETIME NOT NULL,
        password_changed_at DATETIME NOT NULL,
        last_login_at DATETIME NULL DEFAULT NULL,
        PRIMARY KEY (id),
        UNIQUE KEY uq_users_username (username)
      ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
    `);

    await this.pool.query(`
      CREATE TABLE IF NOT EXISTS files (
        file_id CHAR(32) NOT NULL,
        user_id BIGINT UNSIGNED NOT NULL,
        version VARCHAR(16) NOT NULL DEFAULT '1',
        blob_filename VARCHAR(64) NOT NULL,
        cipher_size BIGINT UNSIGNED NOT NULL,
        cipher_sha256 BINARY(32) NOT NULL,
        content_nonce VARBINARY(16) NOT NULL,
        meta_nonce VARBINARY(16) NOT NULL,
        meta_ciphertext BLOB NOT NULL,
        wrapped_key BLOB NOT NULL,
        signature BINARY(64) NOT NULL,
        created_at VARCHAR(32) NOT NULL,
        PRIMARY KEY (file_id),
        KEY idx_files_user_created (user_id, created_at),
        CONSTRAINT fk_files_user
          FOREIGN KEY (user_id) REFERENCES users (id)
          ON DELETE CASCADE
      ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
    `);

    await this.pool.query(`
      CREATE TABLE IF NOT EXISTS file_blobs (
        file_id CHAR(32) NOT NULL,
        ciphertext LONGBLOB NOT NULL,
        PRIMARY KEY (file_id),
        CONSTRAINT fk_file_blobs_file
          FOREIGN KEY (file_id) REFERENCES files (file_id)
          ON DELETE CASCADE
      ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
    `);

    await this.pool.query(`
      CREATE TABLE IF NOT EXISTS login_attempts (
        attempt_key VARCHAR(160) NOT NULL,
        username VARCHAR(64) NOT NULL,
        client_ip VARCHAR(64) NOT NULL,
        failed_count INT UNSIGNED NOT NULL DEFAULT 0,
        first_failed_at DOUBLE NOT NULL,
        locked_until DOUBLE NOT NULL DEFAULT 0,
        PRIMARY KEY (attempt_key),
        KEY idx_login_attempts_locked (locked_until)
      ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
    `);

    await this.pool.query(`
      CREATE TABLE IF NOT EXISTS audit_logs (
        id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
        actor_user_id BIGINT UNSIGNED NULL DEFAULT NULL,
        actor_username VARCHAR(64) NULL DEFAULT NULL,
        event_type VARCHAR(48) NOT NULL,
        category ENUM('account', 'file', 'security', 'admin') NOT NULL DEFAULT 'security',
        severity ENUM('info', 'success', 'warning', 'danger') NOT NULL DEFAULT 'info',
        summary VARCHAR(255) NOT NULL,
        client_ip VARCHAR(64) NULL DEFAULT NULL,
        created_at DATETIME NOT NULL,
        PRIMARY KEY (id),
        KEY idx_audit_created (created_at),
        KEY idx_audit_category (category),
        CONSTRAINT fk_audit_actor
          FOREIGN KEY (actor_user_id) REFERENCES users (id)
          ON DELETE SET NULL
      ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
    `);
  }

  async close() {
    if (this.pool) {
      await this.pool.end();
      this.pool = null;
    }
  }

  blobPath(blobFilename) {
    const safeName = path.basename(String(blobFilename));
    const resolved = path.resolve(this.config.blobsDir, safeName);
    const parent = path.resolve(this.config.blobsDir);
    if (path.dirname(resolved) !== parent) {
      throw new Error('Invalid encrypted file storage path.');
    }
    return resolved;
  }

  // -- Users ------------------------------------------------------------------

  async createUser({ usernameNorm, displayUsername, role = 'user', bundle }) {
    const [result] = await this.pool.query(
      `INSERT INTO users (
        username, display_username, role, status,
        kdf_name, kdf_salt, kdf_n, kdf_r, kdf_p,
        rsa_public_pem, rsa_priv_nonce, rsa_priv_ct,
        ed_public_pem, ed_priv_nonce, ed_priv_ct,
        created_at, password_changed_at
      ) VALUES (?, ?, ?, 'active', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, UTC_TIMESTAMP(), UTC_TIMESTAMP())`,
      [
        usernameNorm,
        displayUsername,
        role,
        bundle.kdfName,
        bundle.kdfSalt,
        bundle.kdfN,
        bundle.kdfR,
        bundle.kdfP,
        bundle.rsaPublicPem,
        bundle.rsaPrivNonce,
        bundle.rsaPrivCt,
        bundle.edPublicPem,
        bundle.edPrivNonce,
        bundle.edPrivCt,
      ]
    );
    return Number(result.insertId);
  }

  async getUserByUsername(usernameNorm) {
    const [rows] = await this.pool.query('SELECT * FROM users WHERE username = ? LIMIT 1', [
      usernameNorm,
    ]);
    return mapUserRow(rows[0]);
  }

  async getUserById(userId) {
    const [rows] = await this.pool.query('SELECT * FROM users WHERE id = ? LIMIT 1', [userId]);
    return mapUserRow(rows[0]);
  }

  async touchLastLogin(userId) {
    await this.pool.query('UPDATE users SET last_login_at = UTC_TIMESTAMP() WHERE id = ?', [userId]);
  }

  async updateUserWrappedKeys(userId, bundle) {
    await this.pool.query(
      `UPDATE users SET
        kdf_name = ?,
        kdf_salt = ?,
        kdf_n = ?,
        kdf_r = ?,
        kdf_p = ?,
        rsa_priv_nonce = ?,
        rsa_priv_ct = ?,
        ed_priv_nonce = ?,
        ed_priv_ct = ?,
        password_changed_at = UTC_TIMESTAMP()
      WHERE id = ?`,
      [
        bundle.kdfName,
        bundle.kdfSalt,
        bundle.kdfN,
        bundle.kdfR,
        bundle.kdfP,
        bundle.rsaPrivNonce,
        bundle.rsaPrivCt,
        bundle.edPrivNonce,
        bundle.edPrivCt,
        userId,
      ]
    );
  }

  async setUserRole(userId, role) {
    await this.pool.query('UPDATE users SET role = ? WHERE id = ?', [role, userId]);
  }

  async setUserStatus(userId, status) {
    await this.pool.query('UPDATE users SET status = ? WHERE id = ?', [status, userId]);
  }

  async countAdmins() {
    const [rows] = await this.pool.query(
      "SELECT COUNT(*) AS cnt FROM users WHERE role = 'admin'"
    );
    return Number(rows[0].cnt);
  }

  async deleteUserAndBlobs(userId) {
    const [fileRows] = await this.pool.query(
      'SELECT blob_filename FROM files WHERE user_id = ?',
      [userId]
    );
    const [result] = await this.pool.query('DELETE FROM users WHERE id = ?', [userId]);
    if (result.affectedRows === 0) return false;

    for (const row of fileRows) {
      try {
        const target = this.blobPath(row.blob_filename);
        if (fs.existsSync(target)) fs.unlinkSync(target);
      } catch {
        // Best-effort cleanup
      }
    }
    return true;
  }

  // -- Files ------------------------------------------------------------------

  async saveEncryptedFile(record, ciphertextBlob) {
    const blobFilename = `${record.fileId}.bin`;

    if (this.config.storageBackend === 'mysql') {
      const conn = await this.pool.getConnection();
      try {
        await conn.beginTransaction();
        await conn.query(
          `INSERT INTO files (
            file_id, user_id, version, blob_filename,
            cipher_size, cipher_sha256, content_nonce,
            meta_nonce, meta_ciphertext, wrapped_key,
            signature, created_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
          [
            record.fileId,
            record.userId,
            record.version,
            blobFilename,
            record.cipherSize,
            record.cipherSha256,
            record.contentNonce,
            record.metaNonce,
            record.metaCiphertext,
            record.wrappedKey,
            record.signature,
            record.createdAt,
          ]
        );
        await conn.query('INSERT INTO file_blobs (file_id, ciphertext) VALUES (?, ?)', [
          record.fileId,
          ciphertextBlob,
        ]);
        await conn.commit();
      } catch (err) {
        await conn.rollback();
        throw err;
      } finally {
        conn.release();
      }
      return blobFilename;
    }

    const targetPath = this.blobPath(blobFilename);
    const tempPath = this.blobPath(`.tmp_${crypto.randomBytes(8).toString('hex')}.bin`);

    try {
      const fd = fs.openSync(tempPath, 'w');
      try {
        fs.writeFileSync(fd, ciphertextBlob);
        fs.fsyncSync(fd);
      } finally {
        fs.closeSync(fd);
      }
      fs.renameSync(tempPath, targetPath);
    } catch (err) {
      if (fs.existsSync(tempPath)) fs.unlinkSync(tempPath);
      throw err;
    }

    try {
      await this.pool.query(
        `INSERT INTO files (
          file_id, user_id, version, blob_filename,
          cipher_size, cipher_sha256, content_nonce,
          meta_nonce, meta_ciphertext, wrapped_key,
          signature, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        [
          record.fileId,
          record.userId,
          record.version,
          blobFilename,
          record.cipherSize,
          record.cipherSha256,
          record.contentNonce,
          record.metaNonce,
          record.metaCiphertext,
          record.wrappedKey,
          record.signature,
          record.createdAt,
        ]
      );
    } catch (err) {
      if (fs.existsSync(targetPath)) fs.unlinkSync(targetPath);
      throw err;
    }

    return blobFilename;
  }

  async readEncryptedBlob(row) {
    if (this.config.storageBackend === 'mysql') {
      const [rows] = await this.pool.query(
        'SELECT ciphertext FROM file_blobs WHERE file_id = ? LIMIT 1',
        [row.record.fileId]
      );
      if (!rows[0]) return null;
      return toBuffer(rows[0].ciphertext);
    }
    const target = this.blobPath(row.blobFilename);
    if (!fs.existsSync(target)) return null;
    return fs.readFileSync(target);
  }

  async hashEncryptedBlob(row) {
    if (this.config.storageBackend === 'mysql') {
      const [rows] = await this.pool.query(
        'SELECT OCTET_LENGTH(ciphertext) AS size, SHA2(ciphertext, 256) AS sha_hex FROM file_blobs WHERE file_id = ? LIMIT 1',
        [row.record.fileId]
      );
      if (!rows[0] || rows[0].size === null) return null;
      return {
        size: Number(rows[0].size),
        sha256: Buffer.from(String(rows[0].sha_hex), 'hex'),
      };
    }
    const target = this.blobPath(row.blobFilename);
    if (!fs.existsSync(target)) return null;
    return hashFileStream(target);
  }

  async listFilesForUser(userId) {
    const [rows] = await this.pool.query(
      'SELECT * FROM files WHERE user_id = ? ORDER BY created_at DESC',
      [userId]
    );
    return rows.map(mapFileRow);
  }

  async getFileForUser(fileId, userId) {
    const [rows] = await this.pool.query(
      'SELECT * FROM files WHERE file_id = ? AND user_id = ? LIMIT 1',
      [fileId, userId]
    );
    return mapFileRow(rows[0]);
  }

  async deleteFileForUser(fileId, userId) {
    const [rows] = await this.pool.query(
      'SELECT blob_filename FROM files WHERE file_id = ? AND user_id = ? LIMIT 1',
      [fileId, userId]
    );
    if (!rows[0]) return false;

    const blobFilename = rows[0].blob_filename;
    await this.pool.query('DELETE FROM files WHERE file_id = ? AND user_id = ?', [fileId, userId]);

    const target = this.blobPath(blobFilename);
    if (fs.existsSync(target)) fs.unlinkSync(target);
    return true;
  }

  // -- Login attempts ---------------------------------------------------------

  async getLoginAttempt(attemptKey) {
    const [rows] = await this.pool.query(
      'SELECT * FROM login_attempts WHERE attempt_key = ? LIMIT 1',
      [attemptKey]
    );
    if (!rows[0]) return null;
    return {
      attemptKey: rows[0].attempt_key,
      username: rows[0].username,
      clientIp: rows[0].client_ip,
      failedCount: Number(rows[0].failed_count),
      firstFailedAt: Number(rows[0].first_failed_at),
      lockedUntil: Number(rows[0].locked_until),
    };
  }

  async setLoginAttempt({ attemptKey, username, clientIp, failedCount, firstFailedAt, lockedUntil }) {
    await this.pool.query(
      `INSERT INTO login_attempts (attempt_key, username, client_ip, failed_count, first_failed_at, locked_until)
       VALUES (?, ?, ?, ?, ?, ?)
       ON DUPLICATE KEY UPDATE
         failed_count = VALUES(failed_count),
         first_failed_at = VALUES(first_failed_at),
         locked_until = VALUES(locked_until)`,
      [attemptKey, username, clientIp, failedCount, firstFailedAt, lockedUntil]
    );
  }

  async clearLoginAttempt(attemptKey) {
    await this.pool.query('DELETE FROM login_attempts WHERE attempt_key = ?', [attemptKey]);
  }

  async clearLockoutsForUsername(usernameNorm) {
    const [result] = await this.pool.query('DELETE FROM login_attempts WHERE username = ?', [
      usernameNorm,
    ]);
    return Number(result.affectedRows);
  }

  async listActiveLockouts(nowSec = Date.now() / 1000) {
    const [rows] = await this.pool.query(
      `SELECT attempt_key, username, client_ip, failed_count, locked_until
       FROM login_attempts
       WHERE locked_until > ?
       ORDER BY locked_until DESC`,
      [nowSec]
    );
    return rows.map((r) => ({
      attemptKey: r.attempt_key,
      username: r.username,
      clientIp: r.client_ip,
      failedCount: Number(r.failed_count),
      remainingSeconds: Math.max(0, Math.ceil(Number(r.locked_until) - nowSec)),
    }));
  }

  // -- Audit logs -------------------------------------------------------------

  async logEvent({
    actorUserId = null,
    actorUsername = null,
    eventType,
    category = 'security',
    severity = 'info',
    summary,
    clientIp = null,
  }) {
    try {
      await this.pool.query(
        `INSERT INTO audit_logs (
          actor_user_id, actor_username, event_type, category, severity, summary, client_ip, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, UTC_TIMESTAMP())`,
        [
          actorUserId,
          actorUsername,
          eventType,
          category,
          severity,
          String(summary).slice(0, 255),
          clientIp ? String(clientIp).slice(0, 64) : null,
        ]
      );
    } catch {
      // Never break user flow because of audit logging
    }
  }

  // -- Admin privacy-safe queries (NO filenames, NO contents, NO keys!) -------

  async getAdminOverview(nowSec = Date.now() / 1000) {
    const [[userStats]] = await this.pool.query(`
      SELECT
        COUNT(*) AS total_users,
        SUM(CASE WHEN status = 'active' THEN 1 ELSE 0 END) AS active_users,
        SUM(CASE WHEN status = 'suspended' THEN 1 ELSE 0 END) AS suspended_users,
        SUM(CASE WHEN role = 'admin' THEN 1 ELSE 0 END) AS admin_users
      FROM users
    `);

    const [[fileStats]] = await this.pool.query(`
      SELECT
        COUNT(*) AS total_files,
        COALESCE(SUM(cipher_size), 0) AS total_cipher_bytes
      FROM files
    `);

    const [[lockStats]] = await this.pool.query(
      'SELECT COUNT(DISTINCT username) AS locked_accounts FROM login_attempts WHERE locked_until > ?',
      [nowSec]
    );

    const [[alertStats]] = await this.pool.query(
      "SELECT COUNT(*) AS tamper_alerts FROM audit_logs WHERE event_type = 'tamper_blocked'"
    );

    return {
      totalUsers: Number(userStats.total_users || 0),
      activeUsers: Number(userStats.active_users || 0),
      suspendedUsers: Number(userStats.suspended_users || 0),
      adminUsers: Number(userStats.admin_users || 0),
      totalFiles: Number(fileStats.total_files || 0),
      totalCipherBytes: Number(fileStats.total_cipher_bytes || 0),
      lockedAccounts: Number(lockStats.locked_accounts || 0),
      tamperAlerts: Number(alertStats.tamper_alerts || 0),
    };
  }

  async listAdminUsers() {
    const [rows] = await this.pool.query(`
      SELECT
        u.id,
        u.username,
        u.display_username,
        u.role,
        u.status,
        u.created_at,
        u.password_changed_at,
        u.last_login_at,
        COUNT(f.file_id) AS file_count,
        COALESCE(SUM(f.cipher_size), 0) AS total_cipher_bytes
      FROM users u
      LEFT JOIN files f ON f.user_id = u.id
      GROUP BY u.id
      ORDER BY u.role = 'admin' DESC, u.created_at DESC
    `);

    return rows.map((r) => ({
      id: Number(r.id),
      username: r.username,
      displayUsername: r.display_username,
      role: r.role,
      status: r.status,
      createdAt: r.created_at,
      passwordChangedAt: r.password_changed_at,
      lastLoginAt: r.last_login_at,
      fileCount: Number(r.file_count || 0),
      totalCipherBytes: Number(r.total_cipher_bytes || 0),
    }));
  }

  async listAdminFiles(limit = 50) {
    // Intentionally excludes meta_ciphertext, wrapped_key, nonces, and signature contents
    const [rows] = await this.pool.query(
      `SELECT
        f.file_id,
        f.version,
        f.cipher_size,
        f.created_at,
        f.blob_filename,
        u.display_username AS owner_username,
        (fb.file_id IS NOT NULL) AS in_db
       FROM files f
       INNER JOIN users u ON u.id = f.user_id
       LEFT JOIN file_blobs fb ON fb.file_id = f.file_id
       ORDER BY f.created_at DESC
       LIMIT ?`,
      [Number(limit)]
    );

    return rows.map((r) => {
      let blobExists = false;
      if (this.config.storageBackend === 'mysql') {
        blobExists = Boolean(r.in_db);
      } else {
        try {
          blobExists = fs.existsSync(this.blobPath(r.blob_filename));
        } catch {
          blobExists = false;
        }
      }
      return {
        fileId: r.file_id,
        ownerUsername: r.owner_username,
        version: r.version,
        cipherSize: Number(r.cipher_size),
        createdAt: r.created_at,
        blobExists,
      };
    });
  }

  async listAuditLogs({ category = 'all', limit = 60 } = {}) {
    const validCategories = new Set(['account', 'file', 'security', 'admin']);
    if (validCategories.has(category)) {
      const [rows] = await this.pool.query(
        'SELECT * FROM audit_logs WHERE category = ? ORDER BY id DESC LIMIT ?',
        [category, Number(limit)]
      );
      return rows;
    }
    const [rows] = await this.pool.query('SELECT * FROM audit_logs ORDER BY id DESC LIMIT ?', [
      Number(limit),
    ]);
    return rows;
  }
}

module.exports = { VaultDatabase };
