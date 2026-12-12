import { pino } from 'pino';
import { loadConfig } from './config.js';
import { createPool } from './db/pool.js';
import { runMigrations } from './db/migrations.js';
import { createApp } from './app.js';

const config = loadConfig();
const logger = pino({ level: config.LOG_LEVEL });
const db = createPool(config.DATABASE_URL);

const applied = await runMigrations(db);
if (applied.length) logger.info({ applied }, 'Applied migrations');

const server = createApp(config, db, logger).listen(config.PORT, () => {
  logger.info(`API listening on :${config.PORT}`);
});

// Finish in-flight requests on shutdown so a deploy never cuts a request in half.
for (const signal of ['SIGTERM', 'SIGINT'] as const) {
  process.on(signal, () => {
    logger.info({ signal }, 'Shutting down');
    server.close(() => {
      void db.end().then(() => process.exit(0));
    });
    setTimeout(() => process.exit(1), 10_000).unref();
  });
}
