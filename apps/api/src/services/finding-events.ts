import type { FindingEvent, FindingStatus } from '@vulnboard/contracts';
import type { DbClient } from '../db/pool.js';

export interface NewEvent {
  findingId: string;
  actorId: string;
  type: FindingEvent['type'];
  from?: FindingStatus;
  to?: FindingStatus;
  note: string | null;
}

/** Adds a line to a finding's history. */
export async function addEvent(tx: DbClient, event: NewEvent): Promise<void> {
  await tx.query(
    `INSERT INTO finding_events (finding_id, actor_id, type, from_status, to_status, note)
     VALUES ($1, $2, $3, $4, $5, $6)`,
    [event.findingId, event.actorId, event.type, event.from ?? null, event.to ?? null, event.note],
  );
}
