'use strict';

const { createConfig } = require('../src/config');
const { VaultDatabase } = require('../src/db');
const { createApp } = require('../src/server');

let appPromise = null;

async function getApp() {
  if (!appPromise) {
    appPromise = (async () => {
      const config = createConfig({
        storageBackend: process.env.STORAGE_BACKEND || 'mysql',
        trustProxy: true,
        cookieSecure:
          process.env.COOKIE_SECURE !== undefined
            ? String(process.env.COOKIE_SECURE).toLowerCase() === 'true'
            : true,
      });
      const db = new VaultDatabase(config);
      await db.init();
      return createApp({ config, db });
    })().catch((err) => {
      // Allow retry on next invocation if transient DB error happens
      appPromise = null;
      throw err;
    });
  }
  return appPromise;
}

module.exports = async (req, res) => {
  try {
    const app = await getApp();
    return app(req, res);
  } catch (err) {
    console.error('Vercel startup error:', err.message);
    res.statusCode = 500;
    res.setHeader('Content-Type', 'text/plain; charset=utf-8');
    res.end('Kavach could not connect to MySQL. Check MYSQL_URL / MYSQL_HOST / MYSQL_PASSWORD in Vercel Environment Variables.');
  }
};
