/**
 * Types shared by the API, the Angular app and the risk-summary remote.
 * Keep this package free of runtime dependencies: the browser bundles import it.
 */

export const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'] as const;
export type Severity = (typeof SEVERITIES)[number];

export const STATUSES = ['new', 'triaged', 'in_progress', 'fixed', 'accepted_risk', 'false_positive'] as const;
export type FindingStatus = (typeof STATUSES)[number];

/** Statuses that count as "still open" for SLA purposes. */
export const OPEN_STATUSES: readonly FindingStatus[] = ['new', 'triaged', 'in_progress'];

export const ROLES = ['admin', 'triager', 'viewer'] as const;
export type Role = (typeof ROLES)[number];

export const SCAN_SOURCES = ['npm-audit', 'zap', 'trivy'] as const;
export type ScanSource = (typeof SCAN_SOURCES)[number];

/**
 * Allowed status changes. Anything not listed is rejected by the API,
 * and the UI uses the same table to decide which moves to offer.
 */
export const TRANSITIONS: Record<FindingStatus, readonly FindingStatus[]> = {
  new: ['triaged', 'false_positive'],
  triaged: ['in_progress', 'accepted_risk', 'false_positive'],
  in_progress: ['fixed', 'triaged'],
  fixed: ['triaged'],
  accepted_risk: ['triaged'],
  false_positive: ['triaged'],
};

export function canTransition(from: FindingStatus, to: FindingStatus): boolean {
  return TRANSITIONS[from].includes(to);
}

export interface User {
  id: string;
  email: string;
  name: string;
  role: Role;
}

export interface Project {
  id: string;
  name: string;
  repoUrl: string | null;
  openCount: number;
}

export interface Finding {
  id: string;
  projectId: string;
  source: ScanSource;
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
  status: FindingStatus;
  assignee: Pick<User, 'id' | 'name'> | null;
  firstSeen: string;
  lastSeen: string;
  dueAt: string | null;
  resolvedAt: string | null;
  overdue: boolean;
}

export interface FindingEvent {
  id: string;
  type: 'created' | 'status_changed' | 'assigned' | 'reopened' | 'comment';
  fromStatus: FindingStatus | null;
  toStatus: FindingStatus | null;
  note: string | null;
  actor: Pick<User, 'id' | 'name'> | null;
  createdAt: string;
}

export interface FindingDetail extends Finding {
  events: FindingEvent[];
}

export interface Page<T> {
  items: T[];
  total: number;
  page: number;
  pageSize: number;
}

export interface ImportResult {
  scanId: string;
  source: ScanSource;
  parsed: number;
  created: number;
  updated: number;
  reopened: number;
}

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

/**
 * Contract every micro-frontend remote implements. The host gives it an element
 * and props, and gets back handles to push new props and to tear it down.
 */
export interface RemoteHandle<P> {
  update(props: P): void;
  unmount(): void;
}
export type MountFn<P> = (element: HTMLElement, props: P) => RemoteHandle<P>;

export interface RiskSummaryProps {
  summary: RiskSummary;
  /** Optional: where "View findings" links point in the host app. */
  findingsHref?: string;
  theme?: 'light' | 'dark';
}

/** Guesses which scanner produced a report from its shape. Shared so the UI can pre-select the tool. */
export function detectSource(input: unknown): ScanSource | null {
  if (!input || typeof input !== 'object') return null;
  const o = input as Record<string, unknown>;
  if (o['auditReportVersion'] === 2 && 'vulnerabilities' in o) return 'npm-audit';
  if (Array.isArray(o['site'])) return 'zap';
  if (typeof o['SchemaVersion'] === 'number' && 'Results' in o) return 'trivy';
  return null;
}

/** When an answer from an outside source was fetched, and whether that source is down now. */
export interface IntelFreshness {
  fetchedAt: string;
  /** True when the source did not answer and this is the last good copy. */
  stale: boolean;
}

/** One entry in CISA's Known Exploited Vulnerabilities catalogue. */
export interface KevEntry {
  cve: string;
  vendor: string;
  product: string;
  name: string;
  description: string;
  requiredAction: string;
  /** YYYY-MM-DD */
  dateAdded: string;
  /** YYYY-MM-DD */
  dueDate: string;
  /** Known to be used in ransomware campaigns. */
  ransomware: boolean;
  cwes: string[];
}

export interface KevList extends IntelFreshness {
  catalogVersion: string;
  /** Entries in the whole catalogue. */
  total: number;
  items: KevEntry[];
}

/** How likely a CVE is to be exploited in the next 30 days, from FIRST. */
export interface EpssScore {
  /** Probability, 0 to 1. */
  score: number;
  /** Share of all CVEs that score the same or lower, 0 to 1. */
  percentile: number;
  date: string;
}

export interface KevRanking extends IntelFreshness {
  catalogVersion: string;
  /** Highest EPSS score first. A CVE with no score comes last. */
  items: (KevEntry & { epss: EpssScore | null })[];
  /** True when EPSS is down and some scores could not be loaded. */
  epssMissing: boolean;
}

export interface CveScore {
  version: '4.0' | '3.1' | '3.0' | '2.0';
  score: number;
  severity: Severity;
}

export interface CveSummary {
  id: string;
  description: string;
  published: string;
  score: CveScore | null;
  cwes: string[];
  /** Whether CISA lists it as exploited. Null when the catalogue could not be loaded. */
  kev: boolean | null;
}

export interface CveSearchResult extends IntelFreshness {
  /** All matches in NVD; `items` holds the newest. */
  total: number;
  items: CveSummary[];
}
