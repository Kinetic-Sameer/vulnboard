import { Router } from 'express';
import { z } from 'zod';
import { SEVERITIES, STATUSES } from '@vulnboard/contracts';
import type { Db } from '../db/pool.js';
import { requireRole } from '../middleware/session.js';
import { getFinding, listFindings, updateFinding } from '../services/findings.service.js';
import { csv, parse, uuid } from '../utils/validate.js';

const flag = z
  .enum(['true', 'false'])
  .transform((value) => value === 'true')
  .optional();

const listQuery = z.object({
  projectId: uuid.optional(),
  status: z.preprocess(csv, z.array(z.enum(STATUSES)).optional()),
  severity: z.preprocess(csv, z.array(z.enum(SEVERITIES)).optional()),
  assigneeId: uuid.optional(),
  overdue: flag,
  exploited: flag,
  q: z.string().trim().max(100).optional(),
  sort: z.enum(['severity', 'exploitability', 'due', 'recent']).default('severity'),
  page: z.coerce.number().int().min(1).max(10_000).default(1),
  pageSize: z.coerce.number().int().min(1).max(200).default(50),
});

const changeBody = z
  .object({
    status: z.enum(STATUSES).optional(),
    assigneeId: uuid.nullable().optional(),
    note: z.string().max(2000).optional(),
    expectedStatus: z.enum(STATUSES).optional(),
  })
  .refine((body) => body.status || body.assigneeId !== undefined || body.note?.trim(), {
    message: 'Nothing to change',
  });

export function findingRoutes(db: Db) {
  const router = Router();

  router.get('/', requireRole('viewer'), async (req, res) => {
    res.json(await listFindings(db, parse(listQuery, req.query)));
  });

  router.get('/:id', requireRole('viewer'), async (req, res) => {
    res.json(await getFinding(db, parse(uuid, req.params.id)));
  });

  router.patch('/:id', requireRole('triager'), async (req, res) => {
    const id = parse(uuid, req.params.id);
    res.json(await updateFinding(db, id, parse(changeBody, req.body), req.user!.sub));
  });

  return router;
}
