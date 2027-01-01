import type { FindingStatus, ScanSource, Severity } from '@vulnboard/contracts';

export const STATUS_LABELS: Record<FindingStatus, string> = {
  new: 'New',
  triaged: 'Triaged',
  in_progress: 'In progress',
  fixed: 'Fixed',
  accepted_risk: 'Risk accepted',
  false_positive: 'False positive',
};

export const SEVERITY_LABELS: Record<Severity, string> = {
  critical: 'Critical',
  high: 'High',
  medium: 'Medium',
  low: 'Low',
  info: 'Info',
};

export const SOURCE_LABELS: Record<ScanSource, string> = {
  'npm-audit': 'npm audit',
  zap: 'OWASP ZAP',
  trivy: 'Trivy',
  osv: 'OSV',
};
