import type { ScanSource } from './scans.js';
import type { User } from './users.js';

export const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'] as const;
export type Severity = (typeof SEVERITIES)[number];

export const STATUSES = ['new', 'triaged', 'in_progress', 'fixed', 'accepted_risk', 'false_positive'] as const;
export type FindingStatus = (typeof STATUSES)[number];

/** Statuses that count as "still open" for SLA purposes. */
export const OPEN_STATUSES: readonly FindingStatus[] = ['new', 'triaged', 'in_progress'];

/**
 * Allowed status changes. Anything not listed is rejected by the API,
 * and the UI uses the same table to decide which moves to offer.
 */
export const TRANSITIONS: Record<FindingStatus, readonly FindingStatus[]> = {
  new: ['triaged', 'false_positive'],
  triaged: ['in_progress', 'accepted_risk', 'false_positive'],
  in_progress: ['fixed', 'triaged'],
  fixed: ['triaged'],
  accepted_risk: ['triaged'],
  false_positive: ['triaged'],
};

export function canTransition(from: FindingStatus, to: FindingStatus): boolean {
  return TRANSITIONS[from].includes(to);
}

/** Whether attackers use a vulnerability, or are likely to. */
export interface Exploitability {
  /** In CISA's Known Exploited Vulnerabilities catalogue. */
  exploited: boolean;
  /** Known to be used in ransomware campaigns. */
  ransomware: boolean;
  /** EPSS: the chance of being exploited in the next 30 days, 0 to 1. Null when there is no score. */
  epssScore: number | null;
  /** Share of all CVEs that score the same or lower, 0 to 1. */
  epssPercentile: number | null;
  /** Null until every source has answered. Always null for findings with no CVE or advisory to look up. */
  checkedAt: string | null;
}

export interface Finding {
  id: string;
  projectId: string;
  source: ScanSource;
  ruleId: string;
  title: string;
  description: string;
  severity: Severity;
  cvssScore: number | null;
  cwe: string | null;
  cve: string | null;
  component: string | null;
  location: string | null;
  fixAvailable: string | null;
  status: FindingStatus;
  assignee: Pick<User, 'id' | 'name'> | null;
  firstSeen: string;
  lastSeen: string;
  dueAt: string | null;
  resolvedAt: string | null;
  overdue: boolean;
  exploitability: Exploitability;
}

export interface FindingEvent {
  id: string;
  type: 'created' | 'status_changed' | 'assigned' | 'reopened' | 'comment';
  fromStatus: FindingStatus | null;
  toStatus: FindingStatus | null;
  note: string | null;
  actor: Pick<User, 'id' | 'name'> | null;
  createdAt: string;
}

export interface FindingDetail extends Finding {
  events: FindingEvent[];
}
