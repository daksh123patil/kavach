'use strict';

/**
 * Interactive CLI helper to create or promote an Admin account in MySQL.
 * Usage:
 *   npm run create-admin
 * Or non-interactively via environment variables:
 *   ADMIN_USERNAME=admin ADMIN_PASSWORD="YourStrongPassword123!" npm run create-admin
 */

const readline = require('node:readline');
const { createConfig } = require('../src/config');
const { VaultDatabase } = require('../src/db');
const { normalizeUsername, validateUsername, validatePassword } = require('../src/auth');
const { generateUserKeyBundle } = require('../src/cryptoCore');

function ask(rl, question) {
  return new Promise((resolve) => rl.question(question, (ans) => resolve(ans)));
}

async function main() {
  const config = createConfig();
  const db = new VaultDatabase(config);
  await db.init();

  let rawUsername = process.env.ADMIN_USERNAME || '';
  let password = process.env.ADMIN_PASSWORD || '';
  let rl = null;

  try {
    if (!rawUsername) {
      rl = readline.createInterface({ input: process.stdin, output: process.stdout });
      rawUsername = await ask(rl, 'Admin username (3-32 chars): ');
    }

    const userCheck = validateUsername(rawUsername);
    if (!userCheck.ok) {
      console.error('Error:', userCheck.message);
      process.exitCode = 1;
      return;
    }

    const displayUsername = userCheck.value;
    const usernameNorm = normalizeUsername(displayUsername);
    const existing = await db.getUserByUsername(usernameNorm);

    if (existing) {
      await db.setUserRole(existing.id, 'admin');
      await db.setUserStatus(existing.id, 'active');
      await db.logEvent({
        actorUserId: existing.id,
        actorUsername: existing.displayUsername,
        eventType: 'admin_promoted',
        category: 'admin',
        severity: 'warning',
        summary: `Account "${existing.displayUsername}" was granted admin access via CLI.`,
      });
      console.log(`Updated existing account "${existing.displayUsername}" to admin role.`);
      return;
    }

    if (!password) {
      if (!rl) rl = readline.createInterface({ input: process.stdin, output: process.stdout });
      password = await ask(rl, `Admin password (min ${config.minPasswordLength} chars): `);
    }

    const pwCheck = validatePassword(password, config.minPasswordLength, config.maxPasswordLength);
    if (!pwCheck.ok) {
      console.error('Error:', pwCheck.message);
      process.exitCode = 1;
      return;
    }

    console.log('Generating RSA-3072 and Ed25519 keys protected with scrypt...');
    const bundle = await generateUserKeyBundle(usernameNorm, password, config);
    const userId = await db.createUser({
      usernameNorm,
      displayUsername,
      role: 'admin',
      bundle,
    });
    await db.logEvent({
      actorUserId: userId,
      actorUsername: displayUsername,
      eventType: 'admin_created',
      category: 'admin',
      severity: 'success',
      summary: `Admin account "${displayUsername}" created via CLI.`,
    });
    console.log(`Admin account "${displayUsername}" created! Sign in at http://${config.host}:${config.port}/admin/login`);
  } finally {
    if (rl) rl.close();
    await db.close();
  }
}

main().catch((err) => {
  console.error('Could not create admin account:', err.message);
  process.exit(1);
});
