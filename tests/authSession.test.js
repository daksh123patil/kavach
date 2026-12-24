'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');

const {
  validateUsername,
  validatePassword,
  sanitizeFilename,
  VaultSessionManager,
} = require('../src/auth');

test('username and password validation follow policy', () => {
  assert.equal(validateUsername('ab').ok, false);
  assert.equal(validateUsername('daksh.patil').ok, true);
  assert.equal(validatePassword('short', 10).ok, false);
  assert.equal(validatePassword('tencharpwd', 10).ok, true);
});

test('filename sanitizer strips paths and control characters', () => {
  assert.equal(sanitizeFilename('../../etc/passwd'), 'passwd');
  assert.equal(sanitizeFilename('C:\\docs\\my file\r\n.pdf'), 'my file.pdf');
  assert.equal(sanitizeFilename('..'), 'download.bin');
});

test('in-memory session manager enforces 10-minute inactivity auto-lock', () => {
  const manager = new VaultSessionManager(600);
  const t0 = 1_000_000;
  const sess = manager.create({
    userId: 1,
    usernameNorm: 'daksh',
    displayUsername: 'daksh',
    role: 'user',
    keys: {},
    now: t0,
  });

  // Still active at 9m59s
  assert.ok(manager.get(sess.sessionId, { touch: false, now: t0 + 599_000 }));
  assert.equal(manager.remainingSeconds(sess, t0 + 599_000), 1);

  // Expired at 10m00s
  assert.equal(manager.get(sess.sessionId, { touch: false, now: t0 + 600_000 }), null);
});
