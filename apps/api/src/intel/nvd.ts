import { z } from 'zod';
import type { CveScore, CveSummary, Severity } from '@vulnboard/contracts';
import { truncate } from '../utils/text.js';
import { SourceClient, type ClientDeps } from './source-client.js';

// NIST's National Vulnerability Database, CVE API 2.0.
const metric = z.object({
  type: z.string(),
  cvssData: z.object({ baseScore: z.number(), baseSeverity: z.string().optional() }),
  // Version 2 scores keep the severity here.
  baseSeverity: z.string().optional(),
});
type Metric = z.infer<typeof metric>;
const metrics = z.array(metric).default([]);

const response = z.object({
  totalResults: z.number().int(),
  vulnerabilities: z.array(
    z.object({
      cve: z.object({
        id: z.string(),
        published: z.string(),
        descriptions: z.array(z.object({ lang: z.string(), value: z.string() })),
        metrics: z
          .object({
            cvssMetricV40: metrics,
            cvssMetricV31: metrics,
            cvssMetricV30: metrics,
            cvssMetricV2: metrics,
          })
          .prefault({}),
        weaknesses: z.array(z.object({ description: z.array(z.object({ value: z.string() })) })).default([]),
      }),
    }),
  ),
});
type NvdCve = z.infer<typeof response>['vulnerabilities'][number]['cve'];

const VERSIONS = [
  ['cvssMetricV40', '4.0'],
  ['cvssMetricV31', '3.1'],
  ['cvssMetricV30', '3.0'],
  ['cvssMetricV2', '2.0'],
] as const;

const SEVERITY: Record<string, Severity> = {
  CRITICAL: 'critical',
  HIGH: 'high',
  MEDIUM: 'medium',
  LOW: 'low',
  NONE: 'info',
};

/** The newest CVSS version wins, and NVD's own ("Primary") score wins within a version. */
export function bestScore(allMetrics: NvdCve['metrics']): CveScore | null {
  for (const [key, version] of VERSIONS) {
    const metric = allMetrics[key].find(({ type }) => type === 'Primary') ?? allMetrics[key][0];
    if (metric) return { version, score: metric.cvssData.baseScore, severity: severityOf(metric) };
  }
  return null;
}

function severityOf(metric: Metric): Severity {
  const name = metric.cvssData.baseSeverity ?? metric.baseSeverity ?? '';
  return SEVERITY[name.toUpperCase()] ?? 'info';
}

function toSummary(cve: NvdCve): Omit<CveSummary, 'kev'> {
  const weaknesses = cve.weaknesses.flatMap(({ description }) => description.map(({ value }) => value));
  const cwes = weaknesses.filter((id) => /^CWE-\d+$/.test(id));
  return {
    id: cve.id,
    description: truncate(cve.descriptions.find(({ lang }) => lang === 'en')?.value ?? '', 1_000),
    // NVD times are UTC but do not say so.
    published: `${cve.published}Z`,
    score: bestScore(cve.metrics),
    cwes: [...new Set(cwes)],
  };
}

export interface NvdSearch {
  total: number;
  /** Newest first. */
  items: Omit<CveSummary, 'kev'>[];
}

export const CVE_ID = /^CVE-\d{4}-\d{4,}$/i;
const PAGE_SIZE = 20;

export class NvdClient {
  private readonly client: SourceClient;

  constructor(deps: ClientDeps, apiKey?: string) {
    this.client = new SourceClient(
      {
        name: 'NVD',
        baseUrl: 'https://services.nvd.nist.gov/rest/json/cves/2.0',
        // NVD's published limits.
        limit: { max: apiKey ? 50 : 5, windowMs: 30_000 },
        headers: apiKey ? { apiKey } : {},
        timeoutMs: 12_000,
        retries: 1,
      },
      deps,
    );
  }

  /** The 20 newest CVEs that mention the words, or the one CVE when given an id. */
  async search(text: string): Promise<NvdSearch> {
    if (CVE_ID.test(text)) return this.page({ cveId: text.toUpperCase() });

    const query = { keywordSearch: text, resultsPerPage: String(PAGE_SIZE) };
    const first = await this.page(query);
    if (first.total <= PAGE_SIZE) return first;
    // NVD lists the oldest first and cannot sort, so the newest are on the last page.
    return this.page({ ...query, startIndex: String(first.total - PAGE_SIZE) });
  }

  private async page(query: Record<string, string>): Promise<NvdSearch> {
    const data = await this.client.request('', response, { query });
    const items = data.vulnerabilities.map(({ cve }) => toSummary(cve));
    items.sort((a, b) => b.published.localeCompare(a.published));
    return { total: data.totalResults, items };
  }
}
