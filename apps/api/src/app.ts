import express, { type ErrorRequestHandler } from 'express';
import cookieParser from 'cookie-parser';
import helmet from 'helmet';
import { pinoHttp } from 'pino-http';
import type { Logger } from 'pino';
import type { Config } from './config.js';
import type { Db } from './db/pool.js';
import { checkOrigin, readSession } from './auth/middleware.js';
import { TokenService } from './auth/tokens.js';
import { HttpError } from './lib/errors.js';
import { authRoutes } from './routes/auth.js';
import { findingRoutes } from './routes/findings.js';
import { intelRoutes } from './routes/intel.js';
import { IntelService } from './intel/service.js';
import type { ClientDeps } from './intel/source-client.js';

export function createApp(config: Config, db: Db, logger: Logger, outside: ClientDeps = { fetch }) {
  const app = express();
  const tokens = new TokenService(config.JWT_SECRET, config.SESSION_HOURS);

  const intel = new IntelService(db, logger, outside, {
    nvdApiKey: config.NVD_API_KEY,
    githubToken: config.GITHUB_TOKEN,
  });

  app.disable('x-powered-by');
  // The API sits behind nginx in Docker; trust exactly one proxy hop for req.ip.
  app.set('trust proxy', 1);

  app.use(pinoHttp({ logger, redact: ['req.headers.cookie', 'res.headers["set-cookie"]'] }));
  // The API only returns JSON, so it can use a CSP that allows nothing at all.
  app.use(
    helmet({
      contentSecurityPolicy: { useDefaults: false, directives: { defaultSrc: ["'none'"], frameAncestors: ["'none'"] } },
      frameguard: { action: 'deny' },
    }),
  );
  app.use(express.json({ limit: '5mb' }));
  app.use(cookieParser());
  app.use(readSession(tokens));

  app.get('/api/health', async (_req, res) => {
    await db.query('SELECT 1');
    res.json({ status: 'ok' });
  });

  app.use('/api', checkOrigin(config.appOrigins));
  app.use('/api/auth', authRoutes(db, tokens, config.NODE_ENV === 'production'));
  app.use('/api/intel', intelRoutes(intel));
  app.use('/api', findingRoutes(db));

  app.use('/api', (_req, _res, next) => next(new HttpError(404, 'Not found')));

  const onError: ErrorRequestHandler = (err, req, res, _next) => {
    if (err instanceof HttpError) {
      res.status(err.status).json({ error: err.message, details: err.details });
      return;
    }
    if ((err as { type?: string }).type === 'entity.too.large') {
      res.status(413).json({ error: 'That file is too large. The limit is 5 MB.' });
      return;
    }
    if ((err as { type?: string }).type === 'entity.parse.failed') {
      res.status(400).json({ error: 'The request body is not valid JSON' });
      return;
    }
    req.log.error({ err }, 'Unhandled error');
    res.status(500).json({ error: 'Something went wrong on our side' });
  };
  app.use(onError);

  return app;
}
