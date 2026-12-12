import {
  canTransition,
  type FindingDetail,
  type FindingStatus,
  type Finding,
  type Page,
  type Severity,
} from '@vulnboard/contracts';
import { withTransaction, type Db } from '../db/pool.js';
import { HttpError, notFound } from '../lib/errors.js';
import { toEvent, toFinding, type EventRow, type FindingRow } from './mappers.js';

export interface FindingQuery {
  projectId?: string;
  status?: FindingStatus[];
  severity?: Severity[];
  assigneeId?: string;
  overdue?: boolean;
  q?: string;
  sort: 'severity' | 'due' | 'recent';
  page: number;
  pageSize: number;
}

const ORDER_BY: Record<FindingQuery['sort'], string> = {
  // severity is a Postgres enum declared critical -> info, so ASC puts critical first.
  severity: 'severity ASC, cvss_score DESC NULLS LAST, due_at ASC NULLS LAST, id',
  due: 'due_at ASC NULLS LAST, severity ASC, id',
  recent: 'last_seen DESC, id',
};

/** Escapes LIKE wildcards so a search for "50%" means the text, not a pattern. */
const likePattern = (q: string) => `%${q.replace(/[\\%_]/g, (c) => `\\${c}`)}%`;

export async function listFindings(db: Db, query: FindingQuery): Promise<Page<Finding>> {
  const where: string[] = [];
  const params: unknown[] = [];
  const add = (sql: string, value: unknown) => {
    params.push(value);
    where.push(sql.replace('?', `$${params.length}`));
  };

  if (query.projectId) add('project_id = ?', query.projectId);
  if (query.status?.length) add('status = ANY(?::finding_status[])', query.status);
  if (query.severity?.length) add('severity = ANY(?::severity[])', query.severity);
  if (query.assigneeId) add('assignee_id = ?', query.assigneeId);
  if (query.overdue) where.push('overdue');
  if (query.q) {
    params.push(likePattern(query.q));
    const p = `$${params.length}`;
    where.push(`(title ILIKE ${p} OR component ILIKE ${p} OR cve ILIKE ${p} OR rule_id ILIKE ${p})`);
  }

  const whereSql = where.length ? `WHERE ${where.join(' AND ')}` : '';
  const offset = (query.page - 1) * query.pageSize;

  const [rows, count] = await Promise.all([
    db.query<FindingRow>(
      `SELECT * FROM finding_overview ${whereSql}
       ORDER BY ${ORDER_BY[query.sort]}
       LIMIT $${params.length + 1} OFFSET $${params.length + 2}`,
      [...params, query.pageSize, offset],
    ),
    db.query<{ total: number }>(`SELECT count(*)::int AS total FROM finding_overview ${whereSql}`, params),
  ]);

  return {
    items: rows.rows.map(toFinding),
    total: count.rows[0]?.total ?? 0,
    page: query.page,
    pageSize: query.pageSize,
  };
}

export async function getFinding(db: Db, id: string): Promise<FindingDetail> {
  const finding = await db.query<FindingRow>('SELECT * FROM finding_overview WHERE id = $1', [id]);
  const row = finding.rows[0];
  if (!row) throw notFound('Finding');
  const events = await db.query<EventRow>(
    `SELECT e.*, u.name AS actor_name
       FROM finding_events e
       LEFT JOIN users u ON u.id = e.actor_id
      WHERE e.finding_id = $1
      ORDER BY e.created_at, e.id`,
    [id],
  );
  return { ...toFinding(row), events: events.rows.map(toEvent) };
}

export interface FindingChange {
  status?: FindingStatus;
  /** null unassigns. */
  assigneeId?: string | null;
  note?: string;
  /**
   * The status the client last saw. If someone else moved the card in the
   * meantime we refuse the change instead of silently overwriting theirs.
   */
  expectedStatus?: FindingStatus;
}

const RESOLVED: readonly FindingStatus[] = ['fixed', 'accepted_risk', 'false_positive'];

export async function updateFinding(
  db: Db,
  id: string,
  change: FindingChange,
  actorId: string,
): Promise<FindingDetail> {
  await withTransaction(db, async (tx) => {
    const current = (
      await tx.query<{ status: FindingStatus; assignee_id: string | null }>(
        'SELECT status, assignee_id FROM findings WHERE id = $1 FOR UPDATE',
        [id],
      )
    ).rows[0];
    if (!current) throw notFound('Finding');

    if (change.expectedStatus && change.expectedStatus !== current.status) {
      throw new HttpError(
        409,
        `This finding was moved to "${current.status}" by someone else. Refresh and try again.`,
        {
          currentStatus: current.status,
        },
      );
    }

    if (change.status && change.status !== current.status) {
      if (!canTransition(current.status, change.status)) {
        throw new HttpError(422, `A finding cannot move from "${current.status}" to "${change.status}".`);
      }
      if (change.status === 'accepted_risk' && !change.note?.trim()) {
        throw new HttpError(422, 'Accepting a risk needs a note explaining why.');
      }
      const resolving = RESOLVED.includes(change.status);
      await tx.query(
        `UPDATE findings
            SET status = $2::finding_status,
                resolved_at = CASE WHEN $3::boolean THEN now() ELSE NULL END
          WHERE id = $1`,
        [id, change.status, resolving],
      );
      await tx.query(
        `INSERT INTO finding_events (finding_id, actor_id, type, from_status, to_status, note)
         VALUES ($1, $2, 'status_changed', $3, $4, $5)`,
        [id, actorId, current.status, change.status, change.note?.trim() || null],
      );
    } else if (change.note?.trim()) {
      await tx.query(`INSERT INTO finding_events (finding_id, actor_id, type, note) VALUES ($1, $2, 'comment', $3)`, [
        id,
        actorId,
        change.note.trim(),
      ]);
    }

    if (change.assigneeId !== undefined && change.assigneeId !== current.assignee_id) {
      if (change.assigneeId) {
        const exists = await tx.query('SELECT 1 FROM users WHERE id = $1', [change.assigneeId]);
        if (!exists.rowCount) throw new HttpError(422, 'That assignee does not exist.');
      }
      await tx.query('UPDATE findings SET assignee_id = $2 WHERE id = $1', [id, change.assigneeId]);
      await tx.query(
        `INSERT INTO finding_events (finding_id, actor_id, type, note)
         VALUES ($1, $2, 'assigned', COALESCE((SELECT 'Assigned to ' || name FROM users WHERE id = $3), 'Unassigned'))`,
        [id, actorId, change.assigneeId],
      );
    }
  });
  return getFinding(db, id);
}
