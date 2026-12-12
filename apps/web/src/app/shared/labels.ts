import { Pipe, type PipeTransform } from '@angular/core';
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
};

@Pipe({ name: 'statusLabel' })
export class StatusLabelPipe implements PipeTransform {
  transform(status: FindingStatus | null | undefined): string {
    return status ? STATUS_LABELS[status] : '';
  }
}

@Pipe({ name: 'sourceLabel' })
export class SourceLabelPipe implements PipeTransform {
  transform(source: ScanSource): string {
    return SOURCE_LABELS[source];
  }
}

const rtf = new Intl.RelativeTimeFormat('en-GB', { numeric: 'auto' });
const UNITS: [Intl.RelativeTimeFormatUnit, number][] = [
  ['year', 31_536_000],
  ['month', 2_592_000],
  ['week', 604_800],
  ['day', 86_400],
  ['hour', 3_600],
  ['minute', 60],
];

/** "in 3 days", "2 weeks ago". `now` is a parameter so tests do not depend on the clock. */
export function relativeTime(iso: string, now = Date.now()): string {
  const seconds = (Date.parse(iso) - now) / 1000;
  for (const [unit, size] of UNITS) {
    if (Math.abs(seconds) >= size) return rtf.format(Math.round(seconds / size), unit);
  }
  return 'just now';
}

@Pipe({ name: 'relative' })
export class RelativeTimePipe implements PipeTransform {
  transform(iso: string | null | undefined): string {
    return iso ? relativeTime(iso) : '';
  }
}
