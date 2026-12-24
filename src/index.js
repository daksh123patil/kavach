'use strict';

const { createConfig } = require('./config');
const { VaultDatabase } = require('./db');
const { createApp } = require('./server');

async function start() {
  const config = createConfig();
  const db = new VaultDatabase(config);

  try {
    await db.init();
  } catch (err) {
    console.error('\nCould not connect to MySQL!');
    console.error('Please check your .env file (MYSQL_HOST, MYSQL_PORT, MYSQL_USER, MYSQL_PASSWORD, MYSQL_DATABASE).');
    console.error(`Details: ${err.message}\n`);
    process.exit(1);
  }

  const app = createApp({ config, db });
  const server = app.listen(config.port, config.host, () => {
    console.log(`\n  Kavach (Node.js + MySQL) is running!`);
    console.log(`  User Vault:    http://${config.host}:${config.port}`);
    console.log(`  Admin Console: http://${config.host}:${config.port}/admin/login`);
    console.log(`  MySQL DB:      ${config.mysql.user}@${config.mysql.host}:${config.mysql.port}/${config.mysql.database}\n`);
  });

  const shutdown = async () => {
    console.log('\nLocking vault and shutting down...');
    server.close(async () => {
      await db.close();
      process.exit(0);
    });
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}

start();
