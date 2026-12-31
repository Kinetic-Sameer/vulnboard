import { z } from 'zod';
import type { KevEntry } from '@vulnboard/contracts';
import { SourceClient, type ClientDeps } from './source-client.js';

// CISA's Known Exploited Vulnerabilities catalogue, from CISA's own GitHub mirror.
const catalog = z.object({
  catalogVersion: z.string().min(1),
  dateReleased: z.string(),
  // An empty catalogue means a broken file, not a safe world.
  vulnerabilities: z
    .array(
      z.object({
        cveID: z.string().regex(/^CVE-\d{4}-\d{4,}$/),
        vendorProject: z.string(),
        product: z.string(),
        vulnerabilityName: z.string(),
        dateAdded: z.string(),
        shortDescription: z.string(),
        requiredAction: z.string(),
        dueDate: z.string(),
        knownRansomwareCampaignUse: z.string(),
        cwes: z.array(z.string()).default([]),
      }),
    )
    .min(1),
});

export interface KevCatalog {
  version: string;
  /** Newest first. */
  entries: KevEntry[];
}

export class KevClient {
  private readonly client: SourceClient;

  constructor(deps: ClientDeps) {
    this.client = new SourceClient(
      {
        name: 'CISA KEV',
        baseUrl: 'https://raw.githubusercontent.com/cisagov/kev-data/main',
        limit: { max: 10, windowMs: 60_000 },
        maxBytes: 20_000_000,
      },
      deps,
    );
  }

  async catalog(): Promise<KevCatalog> {
    const data = await this.client.request('/known_exploited_vulnerabilities.json', catalog);
    const entries = data.vulnerabilities.map((v): KevEntry => ({
      cve: v.cveID,
      vendor: v.vendorProject,
      product: v.product,
      name: v.vulnerabilityName,
      description: v.shortDescription,
      requiredAction: v.requiredAction,
      dateAdded: v.dateAdded,
      dueDate: v.dueDate,
      ransomware: v.knownRansomwareCampaignUse === 'Known',
      cwes: v.cwes,
    }));
    // The dates are YYYY-MM-DD, so they sort as text.
    entries.sort((a, b) => b.dateAdded.localeCompare(a.dateAdded) || a.cve.localeCompare(b.cve));
    return { version: data.catalogVersion, entries };
  }
}
