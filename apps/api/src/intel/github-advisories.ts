import { z } from 'zod';
import { SourceClient, SourceError, type ClientDeps } from './source-client.js';

// GitHub's reviewed security advisories.
const advisory = z.object({
  ghsa_id: z.string(),
  cve_id: z.string().nullable(),
  html_url: z.string(),
  summary: z.string(),
  severity: z.string(),
  withdrawn_at: z.string().nullish(),
  cwes: z
    .array(z.object({ cwe_id: z.string(), name: z.string() }))
    .nullish()
    .transform((cwes) => cwes ?? []),
});
export type GithubAdvisory = z.infer<typeof advisory>;

export class GithubAdvisoryClient {
  private readonly client: SourceClient;

  constructor(deps: ClientDeps, token?: string) {
    this.client = new SourceClient(
      {
        name: 'GitHub advisories',
        baseUrl: 'https://api.github.com',
        // GitHub allows 60 an hour without a token and 5,000 with one.
        limit: { max: token ? 1_000 : 50, windowMs: 3_600_000 },
        headers: {
          accept: 'application/vnd.github+json',
          'x-github-api-version': '2022-11-28',
          ...(token ? { authorization: `Bearer ${token}` } : {}),
        },
      },
      deps,
    );
  }

  /** One advisory by its GHSA id, or null when GitHub does not have it. */
  async advisory(ghsaId: string): Promise<GithubAdvisory | null> {
    try {
      return await this.client.request(`/advisories/${encodeURIComponent(ghsaId)}`, advisory);
    } catch (err) {
      if (err instanceof SourceError && err.status === 404) return null;
      throw err;
    }
  }
}
