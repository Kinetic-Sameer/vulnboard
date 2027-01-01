import { pino } from 'pino';
import { loadConfig } from './config.js';
import { createPool } from './db/pool.js';
import { runMigrations } from './db/migrations.js';
import { createApp, createServices } from './app.js';

const ENRICH_EVERY_MS = 5 * 60_000;

const config = loadConfig();
const logger = pino({ level: config.LOG_LEVEL });
const db = createPool(config.DATABASE_URL);

const applied = await runMigrations(db);
if (applied.length) logger.info({ applied }, 'Applied migrations');

const services = createServices(config, db, logger);
const server = createApp(config, db, logger, services).listen(config.PORT, () => {
  logger.info(`API listening on :${config.PORT}`);
});
// This also picks up findings that did not come through this process, such as the
// demo data after the nightly reset.
services.enricher.start(ENRICH_EVERY_MS);

// Finish in-flight requests on shutdown so a deploy never cuts a request in half.
for (const signal of ['SIGTERM', 'SIGINT'] as const) {
  process.on(signal, () => {
    logger.info({ signal }, 'Shutting down');
    services.enricher.stop();
    server.close(() => {
      // Enrichment is safe to cut short, so do not wait long for its connection.
      setTimeout(() => process.exit(0), 2_000).unref();
      void db.end().then(() => process.exit(0));
    });
    setTimeout(() => process.exit(1), 10_000).unref();
  });
}
