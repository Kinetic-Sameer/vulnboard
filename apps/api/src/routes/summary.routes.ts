import { Router } from 'express';
import type { Db } from '../db/pool.js';
import { requireRole } from '../middleware/session.js';
import { riskSummary } from '../services/risk-summary.service.js';
import { parse, uuid } from '../utils/validate.js';

export function summaryRoutes(db: Db) {
  const router = Router();

  router.get('/', requireRole('viewer'), async (req, res) => {
    const projectId = req.query['projectId'] ? parse(uuid, req.query['projectId']) : null;
    res.json(await riskSummary(db, projectId));
  });

  return router;
}
