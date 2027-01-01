import {
  canTransition,
  type FindingDetail,
  type FindingStatus,
  type Finding,
  type Page,
  type Severity,
} from '@vulnboard/contracts';
import { withTransaction, type Db, type DbClient } from '../db/pool.js';
import { HttpError, notFound } from '../utils/errors.js';
import { addEvent } from './finding-events.js';
import { toEvent, toFinding, type EventRow, type FindingRow } from './finding-mappers.js';

export interface FindingQuery {
  projectId?: string;
  status?: FindingStatus[];
  severity?: Severity[];
  assigneeId?: string;
  overdue?: boolean;
  /** Only findings in CISA's catalogue of exploited vulnerabilities. */
  exploited?: boolean;
  q?: string;
  sort: 'severity' | 'exploitability' | 'due' | 'recent';
  page: number;
  pageSize: number;
}

// severity is a Postgres enum declared critical -> info, so ASC puts critical first.
const MOST_SEVERE_FIRST = 'severity ASC, cvss_score DESC NULLS LAST, due_at ASC NULLS LAST, id';

const ORDER_BY: Record<FindingQuery['sort'], string> = {
  severity: MOST_SEVERE_FIRST,
  // Exploited already, then most likely to be.
  exploitability: `kev_listed DESC, epss_score DESC NULLS LAST, ${MOST_SEVERE_FIRST}`,
  due: 'due_at ASC NULLS LAST, severity ASC, id',
  recent: 'last_seen DESC, id',
};

/** Escapes LIKE wildcards so a search for "50%" means the text, not a pattern. */
const likePattern = (text: string) => `%${text.replace(/[\\%_]/g, (wildcard) => `\\${wildcard}`)}%`;

/** Collects the conditions of a WHERE clause and numbers their parameters. Write `?` for the value. */
class Filter {
  readonly params: unknown[] = [];
  private readonly conditions: string[] = [];

  add(condition: string, value: unknown): void {
    this.params.push(value);
    this.conditions.push(condition.replaceAll('?', `$${this.params.length}`));
  }

  addIf(isWanted: unknown, condition: string, value: unknown): void {
    if (isWanted) this.add(condition, value);
  }

  toSql(): string {
    return this.conditions.length ? `WHERE ${this.conditions.join(' AND ')}` : '';
  }
}

function toFilter(query: FindingQuery): Filter {
  const filter = new Filter();
  filter.addIf(query.projectId, 'project_id = ?', query.projectId);
  filter.addIf(query.status?.length, 'status = ANY(?::finding_status[])', query.status);
  filter.addIf(query.severity?.length, 'severity = ANY(?::severity[])', query.severity);
  filter.addIf(query.assigneeId, 'assignee_id = ?', query.assigneeId);
  filter.addIf(query.overdue, 'overdue = ?', true);
  filter.addIf(query.exploited, 'kev_listed = ?', true);
  if (query.q) {
    filter.add('(title ILIKE ? OR component ILIKE ? OR cve ILIKE ? OR rule_id ILIKE ?)', likePattern(query.q));
  }
  return filter;
}

export async function listFindings(db: Db, query: FindingQuery): Promise<Page<Finding>> {
  const { page, pageSize } = query;
  const filter = toFilter(query);
  const where = filter.toSql();
  const limit = `$${filter.params.length + 1}`;
  const offset = `$${filter.params.length + 2}`;

  const [rows, count] = await Promise.all([
    db.query<FindingRow>(
      `SELECT * FROM finding_overview ${where}
       ORDER BY ${ORDER_BY[query.sort]}
       LIMIT ${limit} OFFSET ${offset}`,
      [...filter.params, pageSize, (page - 1) * pageSize],
    ),
    db.query<{ total: number }>(`SELECT count(*)::int AS total FROM finding_overview ${where}`, filter.params),
  ]);

  return { items: rows.rows.map(toFinding), total: count.rows[0]!.total, page, pageSize };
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

interface CurrentState {
  id: string;
  status: FindingStatus;
  assignee_id: string | null;
}

export async function updateFinding(
  db: Db,
  id: string,
  change: FindingChange,
  actorId: string,
): Promise<FindingDetail> {
  await withTransaction(db, async (tx) => {
    const current = await lockFinding(tx, id);
    refuseIfMoved(current.status, change.expectedStatus);

    const note = trimmedNote(change);
    if (change.status && change.status !== current.status) {
      await moveFinding(tx, { findingId: id, actorId, from: current.status, to: change.status, note });
    } else if (note) {
      await addEvent(tx, { findingId: id, actorId, type: 'comment', note });
    }

    if (change.assigneeId !== undefined) await assignFinding(tx, current, change.assigneeId, actorId);
  });
  return getFinding(db, id);
}

const trimmedNote = (change: FindingChange) => change.note?.trim() || null;

async function lockFinding(tx: DbClient, id: string): Promise<CurrentState> {
  const { rows } = await tx.query<CurrentState>(
    'SELECT id, status, assignee_id FROM findings WHERE id = $1 FOR UPDATE',
    [id],
  );
  if (!rows[0]) throw notFound('Finding');
  return rows[0];
}

function refuseIfMoved(current: FindingStatus, expected: FindingStatus | undefined): void {
  if (!expected || expected === current) return;
  throw new HttpError(409, `This finding was moved to "${current}" by someone else. Refresh and try again.`, {
    currentStatus: current,
  });
}

interface Move {
  findingId: string;
  actorId: string;
  from: FindingStatus;
  to: FindingStatus;
  note: string | null;
}

async function moveFinding(tx: DbClient, move: Move): Promise<void> {
  refuseInvalidMove(move);
  await tx.query(
    `UPDATE findings
        SET status = $2::finding_status,
            resolved_at = CASE WHEN $3::boolean THEN now() ELSE NULL END
      WHERE id = $1`,
    [move.findingId, move.to, RESOLVED.includes(move.to)],
  );
  await addEvent(tx, { ...move, type: 'status_changed' });
}

function refuseInvalidMove({ from, to, note }: Move): void {
  if (!canTransition(from, to)) throw new HttpError(422, `A finding cannot move from "${from}" to "${to}".`);
  if (to === 'accepted_risk' && !note) throw new HttpError(422, 'Accepting a risk needs a note explaining why.');
}

async function assignFinding(
  tx: DbClient,
  current: CurrentState,
  assigneeId: string | null,
  actorId: string,
): Promise<void> {
  if (assigneeId === current.assignee_id) return;
  const note = assigneeId ? `Assigned to ${await findUserName(tx, assigneeId)}` : 'Unassigned';
  await tx.query('UPDATE findings SET assignee_id = $2 WHERE id = $1', [current.id, assigneeId]);
  await addEvent(tx, { findingId: current.id, actorId, type: 'assigned', note });
}

async function findUserName(tx: DbClient, userId: string): Promise<string> {
  const { rows } = await tx.query<{ name: string }>('SELECT name FROM users WHERE id = $1', [userId]);
  if (!rows[0]) throw new HttpError(422, 'That assignee does not exist.');
  return rows[0].name;
}
