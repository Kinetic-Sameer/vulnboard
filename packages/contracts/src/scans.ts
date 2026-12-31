export const SCAN_SOURCES = ['npm-audit', 'zap', 'trivy'] as const;
export type ScanSource = (typeof SCAN_SOURCES)[number];

export interface ImportResult {
  scanId: string;
  source: ScanSource;
  parsed: number;
  created: number;
  updated: number;
  reopened: number;
}

type JsonObject = Record<string, unknown>;

const LOOKS_LIKE: Record<ScanSource, (report: JsonObject) => boolean> = {
  'npm-audit': (report) => report['auditReportVersion'] === 2 && 'vulnerabilities' in report,
  zap: (report) => Array.isArray(report['site']),
  trivy: (report) => typeof report['SchemaVersion'] === 'number' && 'Results' in report,
};

/** Guesses which scanner produced a report from its shape. Shared so the UI can pre-select the tool. */
export function detectSource(report: unknown): ScanSource | null {
  if (!report || typeof report !== 'object') return null;
  return SCAN_SOURCES.find((source) => LOOKS_LIKE[source](report as JsonObject)) ?? null;
}
