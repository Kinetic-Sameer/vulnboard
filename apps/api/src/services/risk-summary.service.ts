import { SEVERITIES, STATUSES, type RiskSummary } from '@vulnboard/contracts';
import type { Db } from '../db/pool.js';

const IS_OPEN = "status IN ('new', 'triaged', 'in_progress')";
/** A null project means every project. */
const IN_PROJECT = '($1::uuid IS NULL OR project_id = $1)';

/** Counts for one project, or for all of them when `projectId` is null. */
export async function riskSummary(db: Db, projectId: string | null): Promise<RiskSummary> {
  const [bySeverity, byStatus, urgent, medianDaysToFix] = await Promise.all([
    countOpenBySeverity(db, projectId),
    countByStatus(db, projectId),
    countUrgent(db, projectId),
    findMedianDaysToFix(db, projectId),
  ]);
  return {
    projectId,
    bySeverity,
    byStatus,
    ...urgent,
    medianDaysToFix,
    generatedAt: new Date().toISOString(),
  };
}

async function countOpenBySeverity(db: Db, projectId: string | null): Promise<RiskSummary['bySeverity']> {
  const { rows } = await db.query<CountRow>(
    `SELECT severity AS name, count(*)::int AS total FROM findings
      WHERE ${IN_PROJECT} AND ${IS_OPEN} GROUP BY severity`,
    [projectId],
  );
  return toCounts(SEVERITIES, rows);
}

async function countByStatus(db: Db, projectId: string | null): Promise<RiskSummary['byStatus']> {
  const { rows } = await db.query<CountRow>(
    `SELECT status AS name, count(*)::int AS total FROM findings WHERE ${IN_PROJECT} GROUP BY status`,
    [projectId],
  );
  return toCounts(STATUSES, rows);
}

type UrgentCounts = Pick<RiskSummary, 'overdue' | 'dueThisWeek' | 'exploited'>;

async function countUrgent(db: Db, projectId: string | null): Promise<UrgentCounts> {
  const { rows } = await db.query<UrgentCounts>(
    `SELECT count(*) FILTER (WHERE due_at < now())::int AS overdue,
            count(*) FILTER (WHERE due_at >= now() AND due_at < now() + interval '7 days')::int AS "dueThisWeek",
            count(*) FILTER (WHERE kev_listed)::int AS exploited
       FROM findings
      WHERE ${IN_PROJECT} AND ${IS_OPEN}`,
    [projectId],
  );
  return rows[0]!;
}

async function findMedianDaysToFix(db: Db, projectId: string | null): Promise<number | null> {
  const { rows } = await db.query<{ median: number | null }>(
    `SELECT percentile_cont(0.5) WITHIN GROUP (
              ORDER BY extract(epoch FROM resolved_at - first_seen) / 86400
            ) AS median
       FROM findings
      WHERE ${IN_PROJECT} AND status = 'fixed' AND resolved_at > now() - interval '90 days'`,
    [projectId],
  );
  const { median } = rows[0]!;
  return median === null ? null : Math.round(Number(median) * 10) / 10;
}

interface CountRow {
  name: string;
  total: number;
}

/** Every name gets a count, so the ones with no findings show as 0. */
function toCounts<Name extends string>(names: readonly Name[], rows: CountRow[]): Record<Name, number> {
  const totals = new Map(rows.map((row) => [row.name, row.total]));
  return Object.fromEntries(names.map((name) => [name, totals.get(name) ?? 0])) as Record<Name, number>;
}
