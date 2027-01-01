import type { FindingStatus, Severity } from './findings.js';

export interface RiskSummary {
  projectId: string | null;
  bySeverity: Record<Severity, number>;
  byStatus: Record<FindingStatus, number>;
  overdue: number;
  dueThisWeek: number;
  /** Open findings that CISA lists as exploited. */
  exploited: number;
  /** Median days from first seen to fixed, over the last 90 days. Null when nothing was fixed. */
  medianDaysToFix: number | null;
  generatedAt: string;
}
