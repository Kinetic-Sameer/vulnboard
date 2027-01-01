import { useId } from 'react';
import {
  OPEN_STATUSES,
  SEVERITIES,
  type RiskSummary,
  type RiskSummaryProps,
  type Severity,
} from '@vulnboard/contracts';

const SEVERITY_LABEL: Record<Severity, string> = {
  critical: 'Critical',
  high: 'High',
  medium: 'Medium',
  low: 'Low',
  info: 'Info',
};

const STATUS_GROUPS = [
  { key: 'open', label: 'Open', statuses: OPEN_STATUSES },
  { key: 'fixed', label: 'Fixed', statuses: ['fixed'] },
  { key: 'accepted', label: 'Risk accepted', statuses: ['accepted_risk'] },
  { key: 'fp', label: 'False positive', statuses: ['false_positive'] },
] as const;

export function RiskSummaryPanel({ summary, findingsHref, theme }: RiskSummaryProps) {
  return (
    <div className="rs" data-theme={theme}>
      <SeverityBars bySeverity={summary.bySeverity} />
      <StatusSplit byStatus={summary.byStatus} />
      {findingsHref && (
        <a className="rs-link" href={findingsHref}>
          View all findings
        </a>
      )}
    </div>
  );
}

function SeverityBars({ bySeverity }: Pick<RiskSummary, 'bySeverity'>) {
  const titleId = useId();
  const counts = SEVERITIES.map((severity) => bySeverity[severity]);
  const longestBar = Math.max(1, ...counts);

  return (
    <>
      <h3 id={titleId} className="rs-title">
        Open findings by severity <span className="rs-total">{sum(counts)}</span>
      </h3>
      <ul className="rs-bars" aria-labelledby={titleId}>
        {SEVERITIES.map((severity) => (
          <li key={severity} className="rs-bar-row">
            <span className="rs-label">{SEVERITY_LABEL[severity]}</span>
            <span className="rs-track" aria-hidden="true">
              <span
                className={`rs-fill rs-${severity}`}
                style={{ width: `${(bySeverity[severity] / longestBar) * 100}%` }}
              />
            </span>
            <span className="rs-n">{bySeverity[severity]}</span>
          </li>
        ))}
      </ul>
    </>
  );
}

function StatusSplit({ byStatus }: Pick<RiskSummary, 'byStatus'>) {
  const groups = STATUS_GROUPS.map(({ key, label, statuses }) => ({
    key,
    label,
    count: sum(statuses.map((status) => byStatus[status])),
  }));
  const total = Math.max(1, sum(groups.map((group) => group.count)));
  const description = groups.map(({ label, count }) => `${label}: ${count}`).join(', ');

  return (
    <>
      <div className="rs-split" role="img" aria-label={description}>
        {groups
          .filter(({ count }) => count > 0)
          .map(({ key, count }) => (
            <span key={key} className={`rs-seg rs-seg-${key}`} style={{ flexGrow: count / total }} />
          ))}
      </div>
      <ul className="rs-legend">
        {groups.map(({ key, label, count }) => (
          <li key={key}>
            <span className={`rs-dot rs-seg-${key}`} aria-hidden="true" />
            {label} <b>{count}</b>
          </li>
        ))}
      </ul>
    </>
  );
}

const sum = (numbers: number[]) => numbers.reduce((total, number) => total + number, 0);
