'use strict';

const crypto = require('node:crypto');

const USERNAME_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{2,31}$/;

function normalizeUsername(raw = '') {
  return String(raw).trim().toLowerCase();
}

function validateUsername(raw = '') {
  const trimmed = String(raw).trim();
  if (!USERNAME_RE.test(trimmed)) {
    return {
      ok: false,
      message:
        'Please pick a username between 3 and 32 characters using letters, numbers, dots, underscores, or hyphens.',
    };
  }
  return { ok: true, value: trimmed };
}

function validatePassword(password = '', minLength = 10, maxLength = 1024) {
  const value = String(password);
  if (value.length < minLength) {
    return {
      ok: false,
      message: `Please choose a password with at least ${minLength} characters for stronger privacy.`,
    };
  }
  if (value.length > maxLength) {
    return {
      ok: false,
      message: 'That password is a bit too long. Please keep it under 1024 characters.',
    };
  }
  return { ok: true };
}

function sanitizeFilename(rawName = '', fallback = 'download.bin') {
  const base = String(rawName).replace(/\\/g, '/').split('/').pop() || '';
  const cleaned = base.replace(/[\x00-\x1f\x7f]+/g, '').trim();
  if (!cleaned || cleaned === '.' || cleaned === '..') {
    return fallback;
  }
  return cleaned.slice(0, 255);
}

function timingSafeTokenEqual(supplied, expected) {
  if (typeof supplied !== 'string' || typeof expected !== 'string') return false;
  if (!supplied || !expected) return false;
  const a = Buffer.from(supplied, 'utf8');
  const b = Buffer.from(expected, 'utf8');
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

class VaultSessionManager {
  /**
   * Holds unlocked private keys strictly in server memory.
   * Browser cookies only store an opaque random session ID.
   */
  constructor(timeoutSeconds = 600) {
    this.timeoutMs = timeoutSeconds * 1000;
    this.sessions = new Map();
  }

  create({ userId, usernameNorm, displayUsername, role, keys, now = Date.now() }) {
    this._pruneExpired(now);
    const sessionId = crypto.randomBytes(32).toString('base64url');
    const csrfToken = crypto.randomBytes(32).toString('base64url');
    const session = {
      sessionId,
      userId: Number(userId),
      usernameNorm,
      displayUsername,
      role,
      keys,
      csrfToken,
      createdAt: now,
      lastActivity: now,
    };
    this.sessions.set(sessionId, session);
    return session;
  }

  get(sessionId, { touch = true, now = Date.now() } = {}) {
    if (!sessionId) return null;
    this._pruneExpired(now);
    const session = this.sessions.get(sessionId);
    if (!session) return null;
    if (now - session.lastActivity >= this.timeoutMs) {
      this.sessions.delete(sessionId);
      return null;
    }
    if (touch) {
      session.lastActivity = now;
    }
    return session;
  }

  remainingSeconds(session, now = Date.now()) {
    return Math.max(0, Math.ceil((this.timeoutMs - (now - session.lastActivity)) / 1000));
  }

  destroy(sessionId) {
    if (sessionId) this.sessions.delete(sessionId);
  }

  destroyUserSessions(userId, { keepSessionId = null } = {}) {
    const uid = Number(userId);
    for (const [sid, session] of this.sessions.entries()) {
      if (session.userId === uid && sid !== keepSessionId) {
        this.sessions.delete(sid);
      }
    }
  }

  countActiveUsers(now = Date.now()) {
    this._pruneExpired(now);
    return new Set(Array.from(this.sessions.values()).map((s) => s.userId)).size;
  }

  _pruneExpired(now) {
    for (const [sid, session] of this.sessions.entries()) {
      if (now - session.lastActivity >= this.timeoutMs) {
        this.sessions.delete(sid);
      }
    }
  }
}

class LoginRateLimiter {
  constructor(db, config) {
    this.db = db;
    this.config = config;
  }

  _entries(usernameNorm, clientIp) {
    return [
      { key: `user:${usernameNorm}`, username: usernameNorm, clientIp: 'all' },
      { key: `ip_user:${clientIp}:${usernameNorm}`, username: usernameNorm, clientIp },
    ];
  }

  async checkLocked(usernameNorm, clientIp, nowSec = Date.now() / 1000) {
    let remaining = 0;
    for (const entry of this._entries(usernameNorm, clientIp)) {
      const attempt = await this.db.getLoginAttempt(entry.key);
      if (!attempt) continue;
      if (attempt.lockedUntil > nowSec) {
        remaining = Math.max(remaining, Math.ceil(attempt.lockedUntil - nowSec));
      } else if (attempt.lockedUntil > 0) {
        await this.db.clearLoginAttempt(entry.key);
      }
    }
    return remaining;
  }

  async recordFailure(usernameNorm, clientIp, nowSec = Date.now() / 1000) {
    let lockedFor = 0;
    for (const entry of this._entries(usernameNorm, clientIp)) {
      const prev = await this.db.getLoginAttempt(entry.key);
      let count = 1;
      let firstFailedAt = nowSec;
      let lockedUntil = 0;

      if (prev) {
        if (prev.lockedUntil > nowSec) {
          lockedFor = Math.max(lockedFor, Math.ceil(prev.lockedUntil - nowSec));
          continue;
        }
        const expired = nowSec - prev.firstFailedAt > this.config.failedLoginWindowSeconds;
        if (!expired && prev.lockedUntil === 0) {
          count = prev.failedCount + 1;
          firstFailedAt = prev.firstFailedAt;
        }
      }

      if (count >= this.config.maxFailedLogins) {
        lockedUntil = nowSec + this.config.lockoutDurationSeconds;
        lockedFor = Math.max(lockedFor, this.config.lockoutDurationSeconds);
      }

      await this.db.setLoginAttempt({
        attemptKey: entry.key,
        username: entry.username,
        clientIp: entry.clientIp,
        failedCount: count,
        firstFailedAt,
        lockedUntil,
      });
    }
    return lockedFor;
  }

  async clear(usernameNorm, clientIp) {
    for (const entry of this._entries(usernameNorm, clientIp)) {
      await this.db.clearLoginAttempt(entry.key);
    }
  }
}

module.exports = {
  normalizeUsername,
  validateUsername,
  validatePassword,
  sanitizeFilename,
  timingSafeTokenEqual,
  VaultSessionManager,
  LoginRateLimiter,
};
