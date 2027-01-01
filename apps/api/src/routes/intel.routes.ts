import { Router } from 'express';
import { z } from 'zod';
import { requireRole } from '../middleware/session.js';
import type { IntelService } from '../intel/intel.service.js';
import { limitSearches } from '../middleware/rate-limits.js';
import { parse } from '../utils/validate.js';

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

  router.get('/kev', async (req, res) => {
    res.json(await intel.newestKev(parse(kevQuery, req.query).limit));
  });

  router.get('/kev/ranked', async (_req, res) => {
    res.json(await intel.rankedKev());
  });

  router.get('/cves', limitSearches(), async (req, res) => {
    res.json(await intel.searchCves(parse(searchQuery, req.query).q));
  });

  return router;
}
