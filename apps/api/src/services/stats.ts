import { SEVERITIES, STATUSES, type FindingStatus, type RiskSummary, type Severity } from '@vulnboard/contracts';
import type { Db } from '../db/pool.js';

export async function riskSummary(db: Db, projectId: string | null): Promise<RiskSummary> {
  const scope = projectId ? 'WHERE project_id = $1' : '';
  const params = projectId ? [projectId] : [];

  const [severity, status, sla, mttr] = await Promise.all([
    db.query<{ severity: Severity; n: number }>(
      `SELECT severity, count(*)::int AS n FROM findings
       ${scope ? `${scope} AND` : 'WHERE'} status IN ('new', 'triaged', 'in_progress')
       GROUP BY severity`,
      params,
    ),
    db.query<{ status: FindingStatus; n: number }>(
      `SELECT status, count(*)::int AS n FROM findings ${scope} GROUP BY status`,
      params,
    ),
    db.query<{ overdue: number; due_week: number }>(
      `SELECT count(*) FILTER (WHERE due_at < now())::int AS overdue,
              count(*) FILTER (WHERE due_at >= now() AND due_at < now() + interval '7 days')::int AS due_week
         FROM findings
        ${scope ? `${scope} AND` : 'WHERE'} status IN ('new', 'triaged', 'in_progress')`,
      params,
    ),
    db.query<{ median: number | null }>(
      `SELECT percentile_cont(0.5) WITHIN GROUP (
                ORDER BY extract(epoch FROM resolved_at - first_seen) / 86400
              ) AS median
         FROM findings
        ${scope ? `${scope} AND` : 'WHERE'} status = 'fixed' AND resolved_at > now() - interval '90 days'`,
      params,
    ),
  ]);

  const bySeverity = Object.fromEntries(SEVERITIES.map((s) => [s, 0])) as Record<Severity, number>;
  for (const r of severity.rows) bySeverity[r.severity] = r.n;
  const byStatus = Object.fromEntries(STATUSES.map((s) => [s, 0])) as Record<FindingStatus, number>;
  for (const r of status.rows) byStatus[r.status] = r.n;
  const median = mttr.rows[0]?.median;

  return {
    projectId,
    bySeverity,
    byStatus,
    overdue: sla.rows[0]?.overdue ?? 0,
    dueThisWeek: sla.rows[0]?.due_week ?? 0,
    medianDaysToFix: median === null || median === undefined ? null : Math.round(Number(median) * 10) / 10,
    generatedAt: new Date().toISOString(),
  };
}
