import { Router } from 'express';
import { rateLimit } from 'express-rate-limit';
import { z } from 'zod';
import { requireRole } from '../auth/middleware.js';
import type { IntelService } from '../intel/service.js';
import { HttpError } from '../lib/errors.js';
import { parse } from '../lib/validate.js';

const kevQuery = z.object({ limit: z.coerce.number().int().min(1).max(100).default(20) });
const searchQuery = z.object({
  q: z
    .string()
    .trim()
    .min(3)
    .max(100)
    // Control characters have no place in a search and Postgres cannot store NUL.
    .regex(/^\P{Cc}*$/u),
});

export function intelRoutes(intel: IntelService) {
  const router = Router();
  router.use(requireRole('viewer'));

  // Every new search spends some of the server's small NVD allowance.
  const searchLimiter = rateLimit({
    windowMs: 60_000,
    limit: 30,
    standardHeaders: 'draft-8',
    legacyHeaders: false,
    keyGenerator: (req) => req.user!.sub,
    handler: (_req, _res, next) => next(new HttpError(429, 'Too many searches. Try again in a minute.')),
  });

  router.get('/kev', async (req, res) => {
    res.json(await intel.newestKev(parse(kevQuery, req.query).limit));
  });

  router.get('/kev/ranked', async (_req, res) => {
    res.json(await intel.rankedKev());
  });

  router.get('/cves', searchLimiter, async (req, res) => {
    res.json(await intel.searchCves(parse(searchQuery, req.query).q));
  });

  return router;
}
