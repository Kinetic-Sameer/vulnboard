import type { Severity } from './findings.js';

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
