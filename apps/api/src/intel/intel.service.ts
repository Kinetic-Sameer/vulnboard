import type { Logger } from 'pino';
import type { CveSearchResult, EpssScore, KevList, KevRanking } from '@vulnboard/contracts';
import type { Db } from '../db/pool.js';
import { chunk } from '../utils/arrays.js';
import { mapConcurrently } from '../utils/concurrency.js';
import { HttpError } from '../utils/errors.js';
import { IntelCache, type CacheEntry } from './cache.js';
import { EPSS_BATCH_SIZE, EpssClient } from './epss.js';
import { GithubAdvisoryClient, type GithubAdvisory } from './github-advisories.js';
import { KevClient, type KevCatalog } from './kev.js';
import { NvdClient, type NvdSearch } from './nvd.js';
import { OSV_BATCH_SIZE, OsvClient, type OsvVulnerability, type PackageVersion } from './osv.js';
import { SourceError, type ClientDeps } from './source-client.js';

const HOUR = 3_600_000;

// The number goes up when the stored shape changes, so old rows are ignored.
const KEV = { source: 'kev:1', ttl: HOUR };
const SEARCH = { source: 'nvd-search:1', ttl: HOUR };
// EPSS publishes once a day.
const EPSS = { source: 'epss:1', ttl: 12 * HOUR };
const OSV = { source: 'osv:1', ttl: 24 * HOUR };
const GITHUB = { source: 'github-advisory:1', ttl: 24 * HOUR };

const RANKED_CVES = 100;
const EPSS_CONCURRENCY = 2;
const OSV_CONCURRENCY = 8;

interface Loaded<T> extends CacheEntry<T> {
  /** True when the source is down and this is the last good copy. */
  stale: boolean;
}

export interface IntelKeys {
  nvdApiKey?: string;
  githubToken?: string;
}

/** Threat intelligence from outside sources: cached, and still there when a source is not. */
export class IntelService {
  private readonly cache: IntelCache;
  private readonly kevClient: KevClient;
  private readonly nvd: NvdClient;
  private readonly epss: EpssClient;
  private readonly osv: OsvClient;
  private readonly github: GithubAdvisoryClient;
  /** Requests for the same thing at the same time share one call. */
  private readonly inFlight = new Map<string, Promise<Loaded<unknown>>>();

  constructor(
    db: Db,
    private readonly logger: Logger,
    deps: ClientDeps,
    keys: IntelKeys = {},
  ) {
    this.cache = new IntelCache(db);
    this.kevClient = new KevClient(deps);
    this.nvd = new NvdClient(deps, keys.nvdApiKey);
    this.epss = new EpssClient(deps);
    this.osv = new OsvClient(deps);
    this.github = new GithubAdvisoryClient(deps, keys.githubToken);
  }

  /** The whole catalogue of vulnerabilities known to be exploited. */
  kevCatalog(): Promise<Loaded<KevCatalog>> {
    return this.load(KEV, 'catalog', async () => {
      const catalog = await this.kevClient.catalog();
      await this.cache.prune();
      return catalog;
    });
  }

  async newestKev(limit: number): Promise<KevList> {
    const { value, fetchedAt, stale } = await this.kevCatalog();
    return {
      catalogVersion: value.version,
      total: value.entries.length,
      items: value.entries.slice(0, limit),
      fetchedAt,
      stale,
    };
  }

  /** The 100 newest exploited CVEs, most likely to be exploited again first. */
  async rankedKev(): Promise<KevRanking> {
    const { value, fetchedAt, stale } = await this.kevCatalog();
    const newest = value.entries.slice(0, RANKED_CVES);
    const epss = await this.epssScores(newest.map((entry) => entry.cve));
    const items = newest.map((entry) => ({ ...entry, epss: epss.scores.get(entry.cve) ?? null }));
    // The sort is stable, so CVEs with no score stay newest first at the end.
    items.sort((a, b) => (b.epss?.score ?? -1) - (a.epss?.score ?? -1));
    return {
      catalogVersion: value.version,
      items,
      fetchedAt,
      stale: stale || epss.stale,
      epssMissing: epss.missing.size > 0,
    };
  }

  /**
   * EPSS scores by CVE. `missing` holds the CVEs we have no answer for because the
   * source is down; a CVE that EPSS has simply not scored is not in it.
   */
  async epssScores(cves: string[]): Promise<{ scores: Map<string, EpssScore>; stale: boolean; missing: Set<string> }> {
    const wanted = [...new Set(cves)];
    const known = await this.cache.getMany<EpssScore | null>(EPSS.source, wanted);
    const outdated = wanted.filter((cve) => !isFresh(known.get(cve), EPSS.ttl));
    const unanswered = await this.refreshEpss(outdated, known);

    const scores = new Map<string, EpssScore>();
    for (const [cve, entry] of known) if (entry.value) scores.set(cve, entry.value);
    return {
      scores,
      stale: unanswered.some((cve) => known.has(cve)),
      missing: new Set(unanswered.filter((cve) => !known.has(cve))),
    };
  }

  /** Fetches scores in batches and adds them to `known`. Returns the CVEs EPSS did not answer for. */
  private async refreshEpss(cves: string[], known: Map<string, CacheEntry<EpssScore | null>>): Promise<string[]> {
    const batches = chunk(cves, EPSS_BATCH_SIZE);
    const answers = await mapConcurrently(batches, EPSS_CONCURRENCY, (batch) => this.fetchEpssBatch(batch));
    const fetchedAt = new Date().toISOString();
    for (const [cve, value] of answers.flatMap((answer) => [...(answer ?? [])])) known.set(cve, { value, fetchedAt });
    return batches.filter((_, index) => !answers[index]).flat();
  }

  /** Null when EPSS is down. A CVE that has no score yet is stored as null, so it is not asked for again. */
  private async fetchEpssBatch(cves: string[]): Promise<Map<string, EpssScore | null> | null> {
    try {
      const found = await this.epss.scores(cves);
      const answers = new Map(cves.map((cve) => [cve, found.get(cve) ?? null]));
      await this.cache.put(EPSS.source, answers);
      return answers;
    } catch (error) {
      this.logSourceFailure(error);
      return null;
    }
  }

  /** CVEs that mention the words, newest first, marked when they are known to be exploited. */
  async searchCves(text: string): Promise<CveSearchResult> {
    const query = text.trim().replace(/\s+/g, ' ').toLowerCase();
    const found = await this.load<NvdSearch>(SEARCH, query, () => this.nvd.search(query));
    // The search is still useful without the KEV marks.
    const kev = await this.kevCatalog().catch(() => null);
    const exploited = new Set(kev?.value.entries.map((entry) => entry.cve));
    return {
      total: found.value.total,
      items: found.value.items.map((cve) => ({ ...cve, kev: kev ? exploited.has(cve.id) : null })),
      fetchedAt: found.fetchedAt,
      stale: found.stale,
    };
  }

  async osvVulnerability(id: string): Promise<OsvVulnerability | null> {
    return (await this.load(OSV, id, () => this.osv.vulnerability(id))).value;
  }

  /** The advisories that apply to each npm package, in the same order as the packages. All of them, or it throws. */
  async osvAdvisories(packages: PackageVersion[]): Promise<OsvVulnerability[][]> {
    const idsByPackage = await this.queryOsv(packages);
    const ids = [...new Set(idsByPackage.flat())];
    const advisories = await mapConcurrently(ids, OSV_CONCURRENCY, (id) => this.osvVulnerability(id));
    const advisoryById = new Map(ids.map((id, index) => [id, advisories[index]]));
    return idsByPackage.map((packageIds) => packageIds.flatMap((id) => advisoryById.get(id) ?? []));
  }

  /** Not cached: a scan should know about today's advisories. */
  private async queryOsv(packages: PackageVersion[]): Promise<string[][]> {
    try {
      const answers = [];
      for (const batch of chunk(packages, OSV_BATCH_SIZE)) answers.push(...(await this.osv.query(batch)));
      return answers;
    } catch (error) {
      this.logSourceFailure(error);
      throw unavailable();
    }
  }

  async githubAdvisory(ghsaId: string): Promise<GithubAdvisory | null> {
    return (await this.load(GITHUB, ghsaId, () => this.github.advisory(ghsaId))).value;
  }

  private load<T>(
    kind: { source: string; ttl: number },
    key: string,
    fetchValue: () => Promise<T>,
  ): Promise<Loaded<T>> {
    const id = `${kind.source} ${key}`;
    const running = this.inFlight.get(id);
    if (running) return running as Promise<Loaded<T>>;
    const started = this.loadOnce(kind, key, fetchValue).finally(() => this.inFlight.delete(id));
    this.inFlight.set(id, started);
    return started;
  }

  private async loadOnce<T>(
    { source, ttl }: { source: string; ttl: number },
    key: string,
    fetchValue: () => Promise<T>,
  ): Promise<Loaded<T>> {
    const known = await this.cache.get<T>(source, key);
    if (known && isFresh(known, ttl)) return { ...known, stale: false };
    try {
      const value = await fetchValue();
      await this.cache.put(source, new Map([[key, value]]));
      return { value, fetchedAt: new Date().toISOString(), stale: false };
    } catch (err) {
      this.logSourceFailure(err);
      if (known) return { ...known, stale: true };
      throw unavailable();
    }
  }

  /** Logs a source that let us down. Anything else is our own bug, so it is thrown. */
  private logSourceFailure(err: unknown): void {
    if (!(err instanceof SourceError)) throw err;
    this.logger.warn({ source: err.source, status: err.status, reason: err.message }, 'Threat intel source failed');
  }
}

const unavailable = () =>
  new HttpError(503, 'This threat intelligence source is not answering. Try again in a minute.');

function isFresh(entry: CacheEntry<unknown> | undefined, ttl: number): boolean {
  return entry !== undefined && Date.now() - Date.parse(entry.fetchedAt) < ttl;
}
