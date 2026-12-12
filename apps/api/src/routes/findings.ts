import { Router } from 'express';
import { z } from 'zod';
import { SCAN_SOURCES, SEVERITIES, STATUSES } from '@vulnboard/contracts';
import type { Db } from '../db/pool.js';
import { requireRole } from '../auth/middleware.js';
import { csv, parse } from '../lib/validate.js';
import { getFinding, listFindings, updateFinding } from '../services/findings.js';
import { importScan } from '../services/scans.js';
import { riskSummary } from '../services/stats.js';
import { createProject, listProjects, listUsers } from '../services/users.js';
import { detectSource } from '../importers/index.js';
import { HttpError } from '../lib/errors.js';
import { ReportFormatError } from '../importers/index.js';

const uuid = z.string().uuid();

const listQuery = z.object({
  projectId: uuid.optional(),
  status: z.preprocess(csv, z.array(z.enum(STATUSES)).optional()),
  severity: z.preprocess(csv, z.array(z.enum(SEVERITIES)).optional()),
  assigneeId: uuid.optional(),
  overdue: z
    .enum(['true', 'false'])
    .transform((v) => v === 'true')
    .optional(),
  q: z.string().trim().max(100).optional(),
  sort: z.enum(['severity', 'due', 'recent']).default('severity'),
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
  .refine((b) => b.status || b.assigneeId !== undefined || b.note?.trim(), {
    message: 'Nothing to change',
  });

const importBody = z.object({
  source: z.enum(SCAN_SOURCES).optional(),
  fileName: z.string().trim().min(1).max(200),
  report: z.unknown(),
});

const projectBody = z.object({
  name: z.string().trim().min(1).max(120),
  repoUrl: z.string().trim().url().max(500).nullable().default(null),
});

export function findingRoutes(db: Db) {
  const router = Router();

  router.get('/projects', requireRole('viewer'), async (_req, res) => {
    res.json(await listProjects(db));
  });

  router.post('/projects', requireRole('admin'), async (req, res) => {
    const body = parse(projectBody, req.body);
    try {
      res.status(201).json(await createProject(db, body));
    } catch (err) {
      if ((err as { code?: string }).code === '23505')
        throw new HttpError(409, 'A project with that name already exists');
      throw err;
    }
  });

  router.post('/projects/:id/scans', requireRole('triager'), async (req, res) => {
    const projectId = parse(uuid, req.params.id);
    const body = parse(importBody, req.body);
    const source = body.source ?? detectSource(body.report);
    if (!source)
      throw new HttpError(422, 'Could not tell which scanner produced this file. Choose npm audit, ZAP or Trivy.');
    try {
      const result = await importScan(db, {
        projectId,
        source,
        fileName: body.fileName,
        report: body.report,
        importedBy: req.user!.sub,
      });
      res.status(201).json(result);
    } catch (err) {
      if (err instanceof ReportFormatError) throw new HttpError(422, err.message);
      throw err;
    }
  });

  router.get('/findings', requireRole('viewer'), async (req, res) => {
    res.json(await listFindings(db, parse(listQuery, req.query)));
  });

  router.get('/findings/:id', requireRole('viewer'), async (req, res) => {
    res.json(await getFinding(db, parse(uuid, req.params.id)));
  });

  router.patch('/findings/:id', requireRole('triager'), async (req, res) => {
    const id = parse(uuid, req.params.id);
    res.json(await updateFinding(db, id, parse(changeBody, req.body), req.user!.sub));
  });

  router.get('/summary', requireRole('viewer'), async (req, res) => {
    const projectId = req.query['projectId'] ? parse(uuid, req.query['projectId']) : null;
    res.json(await riskSummary(db, projectId));
  });

  router.get('/users', requireRole('triager'), async (_req, res) => {
    res.json(await listUsers(db));
  });

  return router;
}
