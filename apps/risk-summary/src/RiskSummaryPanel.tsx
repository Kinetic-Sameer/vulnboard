import { useId } from 'react';
import { OPEN_STATUSES, SEVERITIES, type RiskSummaryProps, type Severity } from '@vulnboard/contracts';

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
  const titleId = useId();
  const counts = SEVERITIES.map((s) => ({ severity: s, n: summary.bySeverity[s] }));
  const max = Math.max(1, ...counts.map((c) => c.n));
  const totalOpen = counts.reduce((sum, c) => sum + c.n, 0);

  const groups = STATUS_GROUPS.map((g) => ({
    ...g,
    n: g.statuses.reduce((sum, s) => sum + summary.byStatus[s], 0),
  }));
  const totalAll = Math.max(
    1,
    groups.reduce((sum, g) => sum + g.n, 0),
  );

  return (
    <div className="rs" data-theme={theme}>
      <h3 id={titleId} className="rs-title">
        Open findings by severity <span className="rs-total">{totalOpen}</span>
      </h3>

      <ul className="rs-bars" aria-labelledby={titleId}>
        {counts.map(({ severity, n }) => (
          <li key={severity} className="rs-bar-row">
            <span className="rs-label">{SEVERITY_LABEL[severity]}</span>
            <span className="rs-track" aria-hidden="true">
              <span className={`rs-fill rs-${severity}`} style={{ width: `${(n / max) * 100}%` }} />
            </span>
            <span className="rs-n">{n}</span>
          </li>
        ))}
      </ul>

      <div className="rs-split" role="img" aria-label={groups.map((g) => `${g.label}: ${g.n}`).join(', ')}>
        {groups
          .filter((g) => g.n > 0)
          .map((g) => (
            <span key={g.key} className={`rs-seg rs-seg-${g.key}`} style={{ flexGrow: g.n / totalAll }} />
          ))}
      </div>
      <ul className="rs-legend">
        {groups.map((g) => (
          <li key={g.key}>
            <span className={`rs-dot rs-seg-${g.key}`} aria-hidden="true" />
            {g.label} <b>{g.n}</b>
          </li>
        ))}
      </ul>

      {findingsHref && (
        <a className="rs-link" href={findingsHref}>
          View all findings
        </a>
      )}
    </div>
  );
}
