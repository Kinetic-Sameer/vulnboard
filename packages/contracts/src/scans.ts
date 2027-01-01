export const SCAN_SOURCES = ['npm-audit', 'zap', 'trivy', 'osv'] as const;
export type ScanSource = (typeof SCAN_SOURCES)[number];

export interface ImportResult {
  scanId: string;
  source: ScanSource;
  parsed: number;
  created: number;
  updated: number;
  reopened: number;
  /** Only for a package-lock.json. Packages from outside the public npm registry are skipped, to keep their names private. */
  packages?: { checked: number; skipped: number };
}

type JsonObject = Record<string, unknown>;

const LOOKS_LIKE: Record<ScanSource, (report: JsonObject) => boolean> = {
  'npm-audit': (report) => report['auditReportVersion'] === 2 && 'vulnerabilities' in report,
  zap: (report) => Array.isArray(report['site']),
  trivy: (report) => typeof report['SchemaVersion'] === 'number' && 'Results' in report,
  // A package-lock.json, which the API checks against OSV.
  osv: (report) => typeof report['lockfileVersion'] === 'number',
};

/** Guesses which scanner produced a report from its shape. Shared so the UI can pre-select the tool. */
export function detectSource(report: unknown): ScanSource | null {
  if (!report || typeof report !== 'object') return null;
  return SCAN_SOURCES.find((source) => LOOKS_LIKE[source](report as JsonObject)) ?? null;
}
