import type { ImportResult, ScanSource } from '@vulnboard/contracts';
import { withTransaction, type Db } from '../db/pool.js';
import { notFound } from '../lib/errors.js';
import { fingerprint, parseReport, type NormalisedFinding } from '../importers/index.js';

export interface ImportRequest {
  projectId: string;
  source: ScanSource;
  fileName: string;
  report: unknown;
  importedBy: string;
}

/**
 * Parses a scanner report and merges it into the project's findings.
 *
 * - New fingerprint: insert, with a due date from the SLA policy.
 * - Known and still open: refresh last_seen and the scanner's latest wording/score.
 * - Known but marked fixed: the issue is back, so reopen it and log that.
 * - Accepted risks and false positives stay closed: a human already decided.
 */
export async function importScan(db: Db, req: ImportRequest): Promise<ImportResult> {
  const parsed = parseReport(req.source, req.report);

  // One report can list the same issue twice (e.g. two npm paths to one
  // advisory). Collapse those first so the counts mean something.
  const unique = new Map<string, NormalisedFinding>();
  for (const f of parsed) unique.set(fingerprint(req.source, f), f);

  return withTransaction(db, async (tx) => {
    const project = await tx.query('SELECT 1 FROM projects WHERE id = $1', [req.projectId]);
    if (!project.rowCount) throw notFound('Project');

    const scan = await tx.query<{ id: string }>(
      `INSERT INTO scans (project_id, source, file_name, imported_by, parsed_count)
       VALUES ($1, $2, $3, $4, $5) RETURNING id`,
      [req.projectId, req.source, req.fileName, req.importedBy, parsed.length],
    );
    const scanId = scan.rows[0]!.id;

    let created = 0;
    let updated = 0;
    let reopened = 0;

    for (const [fp, f] of unique) {
      // Read the current status first (and lock the row) so we know whether
      // this import created, refreshed or reopened the finding.
      const prev = (
        await tx.query<{ status: string }>(
          'SELECT status FROM findings WHERE project_id = $1 AND fingerprint = $2 FOR UPDATE',
          [req.projectId, fp],
        )
      ).rows[0];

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
          req.projectId,
          fp,
          req.source,
          f.ruleId,
          f.title,
          f.description,
          f.severity,
          f.cvssScore,
          f.cwe,
          f.cve,
          f.component,
          f.location,
          f.fixAvailable,
          scanId,
        ],
      );
      const row = rows[0]!;
      if (!prev) {
        created++;
        await tx.query(
          `INSERT INTO finding_events (finding_id, actor_id, type, to_status, note)
           VALUES ($1, $2, 'created', 'new', $3)`,
          [row.id, req.importedBy, `Imported from ${req.fileName}`],
        );
      } else if (prev.status === 'fixed') {
        reopened++;
        await tx.query(
          `INSERT INTO finding_events (finding_id, actor_id, type, from_status, to_status, note)
           VALUES ($1, $2, 'reopened', 'fixed', 'new', $3)`,
          [row.id, req.importedBy, `Found again in ${req.fileName}`],
        );
      } else {
        updated++;
      }
    }

    await tx.query('UPDATE scans SET created_count = $2 WHERE id = $1', [scanId, created]);
    return { scanId, source: req.source, parsed: parsed.length, created, updated, reopened };
  });
}
