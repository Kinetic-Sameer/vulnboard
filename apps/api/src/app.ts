import express from 'express';
import cookieParser from 'cookie-parser';
import helmet from 'helmet';
import { pinoHttp } from 'pino-http';
import type { Logger } from 'pino';
import type { Config } from './config.js';
import type { Db } from './db/pool.js';
import { checkOrigin } from './middleware/check-origin.js';
import { errorHandler } from './middleware/error-handler.js';
import { limitApiCalls } from './middleware/rate-limits.js';
import { readSession } from './middleware/session.js';
import { PwnedPasswords } from './auth/pwned-passwords.js';
import { TokenService } from './auth/tokens.js';
import { HttpError } from './utils/errors.js';
import { authRoutes } from './routes/auth.routes.js';
import { findingRoutes } from './routes/findings.routes.js';
import { intelRoutes } from './routes/intel.routes.js';
import { projectRoutes } from './routes/projects.routes.js';
import { summaryRoutes } from './routes/summary.routes.js';
import { userRoutes } from './routes/users.routes.js';
import { IntelService } from './intel/intel.service.js';
import type { ClientDeps } from './intel/source-client.js';
import { EnricherService } from './services/enricher.service.js';

export interface Services {
  intel: IntelService;
  enricher: EnricherService;
  pwnedPasswords: PwnedPasswords;
}

export function createServices(config: Config, db: Db, logger: Logger, outside: ClientDeps = { fetch }): Services {
  const intel = new IntelService(db, logger, outside, {
    nvdApiKey: config.NVD_API_KEY,
    githubToken: config.GITHUB_TOKEN,
  });
  return {
    intel,
    enricher: new EnricherService(db, intel, logger),
    pwnedPasswords: new PwnedPasswords(logger, outside),
  };
}

export function createApp(config: Config, db: Db, logger: Logger, services: Services) {
  const app = express();
  const tokens = new TokenService(config.JWT_SECRET, config.SESSION_HOURS);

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
  app.use(limitApiCalls());
  app.use(express.json({ limit: '5mb' }));
  app.use(cookieParser());
  app.use(readSession(tokens));

  app.get('/api/health', async (_req, res) => {
    await db.query('SELECT 1');
    res.json({ status: 'ok' });
  });

  app.use('/api', checkOrigin(config.appOrigins));
  app.use('/api/auth', authRoutes(db, tokens, config, services.pwnedPasswords));
  app.use('/api/intel', intelRoutes(services.intel));
  app.use('/api/projects', projectRoutes(db, services));
  app.use('/api/findings', findingRoutes(db));
  app.use('/api/summary', summaryRoutes(db));
  app.use('/api/users', userRoutes(db));

  app.use('/api', (_req, _res, next) => next(new HttpError(404, 'Not found')));

  app.use(errorHandler);

  return app;
}
