import type { Finding, FindingEvent } from '@vulnboard/contracts';

/* Row shapes as they come back from finding_overview / finding_events. */

export interface FindingRow {
  id: string;
  project_id: string;
  source: Finding['source'];
  rule_id: string;
  title: string;
  description: string;
  severity: Finding['severity'];
  cvss_score: number | null;
  cwe: string | null;
  cve: string | null;
  component: string | null;
  location: string | null;
  fix_available: string | null;
  status: Finding['status'];
  assignee_id: string | null;
  assignee_name: string | null;
  first_seen: string;
  last_seen: string;
  due_at: string | null;
  resolved_at: string | null;
  overdue: boolean;
}

export function toFinding(r: FindingRow): Finding {
  return {
    id: r.id,
    projectId: r.project_id,
    source: r.source,
    ruleId: r.rule_id,
    title: r.title,
    description: r.description,
    severity: r.severity,
    cvssScore: r.cvss_score,
    cwe: r.cwe,
    cve: r.cve,
    component: r.component,
    location: r.location,
    fixAvailable: r.fix_available,
    status: r.status,
    assignee: r.assignee_id ? { id: r.assignee_id, name: r.assignee_name ?? '' } : null,
    firstSeen: r.first_seen,
    lastSeen: r.last_seen,
    dueAt: r.due_at,
    resolvedAt: r.resolved_at,
    overdue: r.overdue,
  };
}

export interface EventRow {
  id: string;
  type: FindingEvent['type'];
  from_status: FindingEvent['fromStatus'];
  to_status: FindingEvent['toStatus'];
  note: string | null;
  actor_id: string | null;
  actor_name: string | null;
  created_at: string;
}

export function toEvent(r: EventRow): FindingEvent {
  return {
    id: r.id,
    type: r.type,
    fromStatus: r.from_status,
    toStatus: r.to_status,
    note: r.note,
    actor: r.actor_id ? { id: r.actor_id, name: r.actor_name ?? '' } : null,
    createdAt: r.created_at,
  };
}
