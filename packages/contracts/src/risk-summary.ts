import type { FindingStatus, Severity } from './findings.js';

export interface RiskSummary {
  projectId: string | null;
  bySeverity: Record<Severity, number>;
  byStatus: Record<FindingStatus, number>;
  overdue: number;
  dueThisWeek: number;
  /** Median days from first seen to fixed, over the last 90 days. Null when nothing was fixed. */
  medianDaysToFix: number | null;
  generatedAt: string;
}
