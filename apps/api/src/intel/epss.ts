import { z } from 'zod';
import type { EpssScore } from '@vulnboard/contracts';
import { SourceClient, type ClientDeps } from './source-client.js';

// FIRST's Exploit Prediction Scoring System. Numbers arrive as strings.
const probability = z.coerce.number().min(0).max(1);
const response = z.object({
  data: z.array(z.object({ cve: z.string(), epss: probability, percentile: probability, date: z.string() })),
});

export const EPSS_BATCH_SIZE = 50;

export class EpssClient {
  private readonly client: SourceClient;

  constructor(deps: ClientDeps) {
    this.client = new SourceClient(
      { name: 'FIRST EPSS', baseUrl: 'https://api.first.org/data/v1', limit: { max: 60, windowMs: 60_000 } },
      deps,
    );
  }

  /** Scores for up to 50 CVEs. A CVE that has no score yet is missing from the result. */
  async scores(cves: string[]): Promise<Map<string, EpssScore>> {
    if (cves.length > EPSS_BATCH_SIZE) throw new RangeError(`At most ${EPSS_BATCH_SIZE} CVEs per request`);
    const { data } = await this.client.request('/epss', response, { query: { cve: cves.join(',') } });
    return new Map(data.map(({ cve, epss, percentile, date }) => [cve, { score: epss, percentile, date }]));
  }
}
