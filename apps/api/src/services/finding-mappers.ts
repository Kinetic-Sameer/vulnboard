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
  kev_listed: boolean;
  kev_ransomware: boolean;
  epss_score: number | null;
  epss_percentile: number | null;
  enriched_at: string | null;
}

export function toFinding(row: FindingRow): Finding {
  return {
    id: row.id,
    projectId: row.project_id,
    source: row.source,
    ruleId: row.rule_id,
    title: row.title,
    description: row.description,
    severity: row.severity,
    cvssScore: row.cvss_score,
    cwe: row.cwe,
    cve: row.cve,
    component: row.component,
    location: row.location,
    fixAvailable: row.fix_available,
    status: row.status,
    assignee: row.assignee_id ? { id: row.assignee_id, name: row.assignee_name ?? '' } : null,
    firstSeen: row.first_seen,
    lastSeen: row.last_seen,
    dueAt: row.due_at,
    resolvedAt: row.resolved_at,
    overdue: row.overdue,
    exploitability: {
      exploited: row.kev_listed,
      ransomware: row.kev_ransomware,
      epssScore: row.epss_score,
      epssPercentile: row.epss_percentile,
      checkedAt: row.enriched_at,
    },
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

export function toEvent(row: EventRow): FindingEvent {
  return {
    id: row.id,
    type: row.type,
    fromStatus: row.from_status,
    toStatus: row.to_status,
    note: row.note,
    actor: row.actor_id ? { id: row.actor_id, name: row.actor_name ?? '' } : null,
    createdAt: row.created_at,
  };
}
