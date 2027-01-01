import { z } from 'zod';
import { SourceClient, SourceError, type ClientDeps } from './source-client.js';

// OSV.dev, an open database of vulnerable package versions.
const vulnerability = z.object({
  id: z.string(),
  summary: z.string().default(''),
  details: z.string().default(''),
  aliases: z.array(z.string()).default([]),
  withdrawn: z.string().optional(),
  severity: z.array(z.object({ type: z.string(), score: z.string() })).default([]),
  affected: z
    .array(
      z.object({
        package: z.object({ name: z.string(), ecosystem: z.string() }).optional(),
        ranges: z
          .array(
            z.object({
              type: z.string(),
              events: z.array(z.object({ introduced: z.string().optional(), fixed: z.string().optional() })),
            }),
          )
          .default([]),
      }),
    )
    .default([]),
  database_specific: z
    .object({ severity: z.string().optional(), cwe_ids: z.array(z.string()).default([]) })
    .prefault({}),
});
export type OsvVulnerability = z.infer<typeof vulnerability>;

// A package with no known problems comes back as {}.
const batchResponse = z.object({
  results: z.array(
    z.object({ vulns: z.array(z.object({ id: z.string() })).default([]), next_page_token: z.string().optional() }),
  ),
});

export interface PackageVersion {
  name: string;
  version: string;
}

export const OSV_BATCH_SIZE = 1_000;
const MAX_PAGES = 10;

export class OsvClient {
  private readonly client: SourceClient;

  constructor(deps: ClientDeps) {
    this.client = new SourceClient(
      { name: 'OSV', baseUrl: 'https://api.osv.dev/v1', limit: { max: 300, windowMs: 60_000 } },
      deps,
    );
  }

  /** One advisory by id, or null when OSV does not have it. */
  async vulnerability(id: string): Promise<OsvVulnerability | null> {
    try {
      return await this.client.request(`/vulns/${encodeURIComponent(id)}`, vulnerability);
    } catch (err) {
      if (err instanceof SourceError && err.status === 404) return null;
      throw err;
    }
  }

  /** Advisory ids for up to 1,000 npm packages, in the same order as the packages. */
  async query(packages: PackageVersion[]): Promise<string[][]> {
    if (packages.length > OSV_BATCH_SIZE) throw new RangeError(`At most ${OSV_BATCH_SIZE} packages per request`);
    const found: string[][] = packages.map(() => []);
    let pending = packages.map((p, index) => ({ p, index, page: undefined as string | undefined }));

    for (let page = 0; pending.length; page++) {
      if (page === MAX_PAGES) throw new SourceError('OSV', 'too many pages');
      const { results } = await this.client.request('/querybatch', batchResponse, {
        body: {
          queries: pending.map(({ p, page: token }) => ({
            package: { name: p.name, ecosystem: 'npm' },
            version: p.version,
            page_token: token,
          })),
        },
      });
      if (results.length !== pending.length) throw new SourceError('OSV', 'answer does not match the question');
      pending = pending.flatMap((query, i) => {
        const result = results[i]!;
        found[query.index]!.push(...result.vulns.map((vuln) => vuln.id));
        return result.next_page_token ? [{ ...query, page: result.next_page_token }] : [];
      });
    }
    return found;
  }
}
