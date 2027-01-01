import type { FindingStatus, ImportResult, ScanSource } from '@vulnboard/contracts';
import { withTransaction, type Db, type DbClient } from '../db/pool.js';
import { notFound } from '../utils/errors.js';
import {
  fingerprint,
  MAX_FINDINGS_PER_REPORT,
  parseReport,
  ReportFormatError,
  type NormalisedFinding,
  type ReportSource,
} from '../importers/index.js';
import { addEvent } from './finding-events.js';

export interface ImportRequest {
  projectId: string;
  source: ScanSource;
  fileName: string;
  report: unknown;
  importedBy: string;
}

type Outcome = 'created' | 'updated' | 'reopened';

/** Imports a report that a scanner wrote. */
export function importReport(db: Db, request: ImportRequest & { source: ReportSource }): Promise<ImportResult> {
  return saveFindings(db, request, parseReport(request.source, request.report));
}

/**
 * Merges findings into the project's.
 *
 * - New fingerprint: insert, with a due date from the SLA policy.
 * - Known and still open: refresh last_seen and the scanner's latest wording/score.
 * - Known but marked fixed: the issue is back, so reopen it and log that.
 * - Accepted risks and false positives stay closed: a human already decided.
 */
export async function saveFindings(db: Db, request: ImportRequest, parsed: NormalisedFinding[]): Promise<ImportResult> {
  refuseIfTooMany(parsed.length);

  // One report can list the same issue twice (e.g. two npm paths to one
  // advisory). Collapse those first so the counts mean something.
  const unique = new Map(parsed.map((finding) => [fingerprint(request.source, finding), finding]));

  return withTransaction(db, async (tx) => {
    const scanId = await startScan(tx, request, parsed.length);
    const counts: Record<Outcome, number> = { created: 0, updated: 0, reopened: 0 };
    for (const [key, finding] of unique) {
      counts[await mergeFinding(tx, request, scanId, key, finding)]++;
    }
    await tx.query('UPDATE scans SET created_count = $2 WHERE id = $1', [scanId, counts.created]);
    return { scanId, source: request.source, parsed: parsed.length, ...counts };
  });
}

function refuseIfTooMany(count: number): void {
  if (count <= MAX_FINDINGS_PER_REPORT) return;
  throw new ReportFormatError(`This report has ${count} findings; the limit is ${MAX_FINDINGS_PER_REPORT} per import.`);
}

async function startScan(tx: DbClient, request: ImportRequest, parsedCount: number): Promise<string> {
  const project = await tx.query('SELECT 1 FROM projects WHERE id = $1', [request.projectId]);
  if (!project.rowCount) throw notFound('Project');

  const { rows } = await tx.query<{ id: string }>(
    `INSERT INTO scans (project_id, source, file_name, imported_by, parsed_count)
     VALUES ($1, $2, $3, $4, $5) RETURNING id`,
    [request.projectId, request.source, request.fileName, request.importedBy, parsedCount],
  );
  return rows[0]!.id;
}

async function mergeFinding(
  tx: DbClient,
  request: ImportRequest,
  scanId: string,
  key: string,
  finding: NormalisedFinding,
): Promise<Outcome> {
  // Read the current status first (and lock the row) so we know whether this
  // import created, refreshed or reopened the finding.
  const previousStatus = await lockStatus(tx, request.projectId, key);
  const findingId = await upsertFinding(tx, request, scanId, key, finding);
  const history = { findingId, actorId: request.importedBy };

  if (!previousStatus) {
    await addEvent(tx, { ...history, type: 'created', to: 'new', note: `Imported from ${request.fileName}` });
    return 'created';
  }
  if (previousStatus === 'fixed') {
    const note = `Found again in ${request.fileName}`;
    await addEvent(tx, { ...history, type: 'reopened', from: 'fixed', to: 'new', note });
    return 'reopened';
  }
  return 'updated';
}

async function lockStatus(tx: DbClient, projectId: string, key: string): Promise<FindingStatus | null> {
  const { rows } = await tx.query<{ status: FindingStatus }>(
    'SELECT status FROM findings WHERE project_id = $1 AND fingerprint = $2 FOR UPDATE',
    [projectId, key],
  );
  return rows[0]?.status ?? null;
}

async function upsertFinding(
  tx: DbClient,
  request: ImportRequest,
  scanId: string,
  key: string,
  finding: NormalisedFinding,
): Promise<string> {
  const { rows } = await tx.query<{ id: string }>(
    `INSERT INTO findings (
       project_id, fingerprint, source, rule_id, title, description, severity, cvss_score,
       cwe, cve, component, location, fix_available, last_scan_id, due_at
     )
     VALUES (
       $1, $2, $3, $4, $5, $6, $7::severity, $8, $9, $10, $11, $12, $13, $14,
       now() + make_interval(days => (SELECT days FROM sla_policies WHERE severity = $7::severity))
     )
     ON CONFLICT ON CONSTRAINT findings_project_fingerprint_key DO UPDATE SET
       last_seen     = now(),
       last_scan_id  = EXCLUDED.last_scan_id,
       title         = EXCLUDED.title,
       description   = EXCLUDED.description,
       severity      = EXCLUDED.severity,
       cvss_score    = EXCLUDED.cvss_score,
       fix_available = EXCLUDED.fix_available,
       status        = CASE WHEN findings.status = 'fixed' THEN 'new' ELSE findings.status END,
       resolved_at   = CASE WHEN findings.status = 'fixed' THEN NULL ELSE findings.resolved_at END,
       due_at        = CASE WHEN findings.status = 'fixed' THEN EXCLUDED.due_at ELSE findings.due_at END
     RETURNING id`,
    [
      request.projectId,
      key,
      request.source,
      finding.ruleId,
      finding.title,
      finding.description,
      finding.severity,
      finding.cvssScore,
      finding.cwe,
      finding.cve,
      finding.component,
      finding.location,
      finding.fixAvailable,
      scanId,
    ],
  );
  return rows[0]!.id;
}
