import { Router } from 'express';
import type { Db } from '../db/pool.js';
import { requireRole } from '../middleware/session.js';
import { listUsers } from '../services/users.service.js';

export function userRoutes(db: Db) {
  const router = Router();

  router.get('/', requireRole('triager'), async (_req, res) => {
    res.json(await listUsers(db));
  });

  return router;
}
