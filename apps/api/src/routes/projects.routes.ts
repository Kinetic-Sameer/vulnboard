import { Router } from 'express';
import { z } from 'zod';
import { detectSource, SCAN_SOURCES, type ScanSource } from '@vulnboard/contracts';
import type { Db } from '../db/pool.js';
import { ReportFormatError } from '../importers/index.js';
import { requireRole } from '../middleware/session.js';
import { createProject, listProjects } from '../services/projects.service.js';
import type { EnricherService } from '../services/enricher.service.js';
import { importScan, type ImportRequest } from '../services/scans.service.js';
import { HttpError } from '../utils/errors.js';
import { parse, uuid } from '../utils/validate.js';

const projectBody = z.object({
  name: z.string().trim().min(1).max(120),
  repoUrl: z.string().trim().url().max(500).nullable().default(null),
});

const importBody = z.object({
  source: z.enum(SCAN_SOURCES).optional(),
  fileName: z.string().trim().min(1).max(200),
  report: z.unknown(),
});

const UNIQUE_VIOLATION = '23505';

export function projectRoutes(db: Db, enricher: EnricherService) {
  const router = Router();

  router.get('/', requireRole('viewer'), async (_req, res) => {
    res.json(await listProjects(db));
  });

  router.post('/', requireRole('admin'), async (req, res) => {
    const project = await createProject(db, parse(projectBody, req.body)).catch(explainDuplicateName);
    res.status(201).json(project);
  });

  router.post('/:id/scans', requireRole('triager'), async (req, res) => {
    const projectId = parse(uuid, req.params.id);
    const { source, fileName, report } = parse(importBody, req.body);
    const request: ImportRequest = {
      projectId,
      source: source ?? requireDetectedSource(report),
      fileName,
      report,
      importedBy: req.user!.sub,
    };
    const result = await importScan(db, request).catch(explainBadReport);
    // Not awaited: the import is done, and the outside sources can be slow or down.
    void enricher.run();
    res.status(201).json(result);
  });

  return router;
}

function requireDetectedSource(report: unknown): ScanSource {
  const source = detectSource(report);
  if (source) return source;
  throw new HttpError(422, 'Could not tell which scanner produced this file. Choose npm audit, ZAP or Trivy.');
}

function explainDuplicateName(error: unknown): never {
  if ((error as { code?: string }).code === UNIQUE_VIOLATION) {
    throw new HttpError(409, 'A project with that name already exists');
  }
  throw error;
}

function explainBadReport(error: unknown): never {
  if (error instanceof ReportFormatError) throw new HttpError(422, error.message);
  throw error;
}
