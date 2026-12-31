import { createHash } from 'node:crypto';
import type { ScanSource, Severity } from '@vulnboard/contracts';

/** A finding in our own shape, whatever tool reported it. */
export interface NormalisedFinding {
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
}

export class ReportFormatError extends Error {}

export const MAX_FINDINGS_PER_REPORT = 5_000;
export const MAX_DESCRIPTION_LENGTH = 4_000;

/**
 * Same issue, same fingerprint, across imports. Deliberately leaves out
 * severity and title: tools re-word and re-score advisories, and that should
 * update the existing finding rather than create a second one.
 */
export function fingerprint(
  source: ScanSource,
  finding: Pick<NormalisedFinding, 'ruleId' | 'component' | 'location'>,
): string {
  return createHash('sha256')
    .update([source, finding.ruleId, finding.component ?? '', finding.location ?? ''].join('␟'))
    .digest('hex');
}

/** "79", 79 and "cwe-79" all become "CWE-79". ZAP's "-1" and anything else mean no known weakness. */
export function normaliseCwe(value: unknown): string | null {
  const digits = String(value ?? '')
    .trim()
    .replace(/^CWE-/i, '');
  return /^\d+$/.test(digits) ? `CWE-${digits}` : null;
}

export function clampScore(value: unknown): number | null {
  const score = Number(value);
  const isCvss = score >= 0 && score <= 10;
  return isCvss ? Math.round(score * 10) / 10 : null;
}
