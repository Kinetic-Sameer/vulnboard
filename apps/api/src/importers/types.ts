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

/**
 * Same issue, same fingerprint, across imports. Deliberately leaves out
 * severity and title: tools re-word and re-score advisories, and that should
 * update the existing finding rather than create a second one.
 */
export function fingerprint(
  source: ScanSource,
  f: Pick<NormalisedFinding, 'ruleId' | 'component' | 'location'>,
): string {
  return createHash('sha256')
    .update([source, f.ruleId, f.component ?? '', f.location ?? ''].join('␟'))
    .digest('hex');
}

export function normaliseCwe(value: unknown): string | null {
  if (value === undefined || value === null || value === '' || value === '-1' || value === -1) return null;
  const text = String(value).trim();
  const digits = text.replace(/^CWE-/i, '');
  return /^\d+$/.test(digits) ? `CWE-${digits}` : null;
}

export function clampScore(value: unknown): number | null {
  const n = typeof value === 'number' ? value : Number(value);
  if (!Number.isFinite(n) || n < 0 || n > 10) return null;
  return Math.round(n * 10) / 10;
}

/** Scanner HTML descriptions (ZAP) to plain text, without pulling in an HTML parser. */
export function stripHtml(html: string): string {
  return html
    .replace(/<\s*br\s*\/?>/gi, '\n')
    .replace(/<\/p>\s*<p>/gi, '\n\n')
    .replace(/<[^>]*>/g, '')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'")
    .replace(/&amp;/g, '&')
    .trim();
}

export function truncate(text: string, max: number): string {
  return text.length <= max ? text : `${text.slice(0, max - 3)}...`;
}
