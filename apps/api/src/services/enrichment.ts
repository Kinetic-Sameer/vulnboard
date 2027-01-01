import type { EpssScore, KevEntry } from '@vulnboard/contracts';
import type { DbClient } from '../db/pool.js';
import type { IntelService } from '../intel/intel.service.js';
import { HttpError } from '../utils/errors.js';

/** Findings are looked at again after this long, which is how a new KEV catalogue reaches them. */
const RECHECK_AFTER = '1 hour';
/** After this many failed lookups OSV is probably down, so leave the rest for the next run. */
const MAX_OSV_FAILURES = 5;

interface DueFinding {
  id: string;
  cve: string | null;
  rule_id: string;
}

/** A finding whose CVE we know. Null means its advisory has none. */
interface ResolvedFinding {
  id: string;
  cve: string | null;
}

interface Answers {
  /** Null when CISA's catalogue could not be loaded. */
  kev: Map<string, KevEntry> | null;
  epss: { scores: Map<string, EpssScore>; missing: Set<string> };
}

interface KevMark {
  listed: boolean;
  ransomware: boolean;
}

interface Enrichment extends ResolvedFinding {
  /** Null when CISA's catalogue could not be loaded. */
  kev: KevMark | null;
  /** Null when there is no score, or EPSS did not answer. */
  epss: EpssScore | null;
  /** False when a source did not answer, so the finding stays due. */
  complete: boolean;
}

/** Marks findings that are known to be exploited, or likely to be. Returns how many were due and how many still are. */
export async function enrichDueFindings(
  client: DbClient,
  intel: IntelService,
): Promise<{ due: number; waiting: number }> {
  const due = await findDue(client);
  if (!due.length) return { due: 0, waiting: 0 };

  const resolved = await resolveCves(due, intel);
  const answers = await askSources(resolved, intel);
  const enrichments = resolved.map((finding) => toEnrichment(finding, answers));
  await save(client, enrichments);

  const done = enrichments.filter((enrichment) => enrichment.complete).length;
  return { due: due.length, waiting: due.length - done };
}

async function findDue(client: DbClient): Promise<DueFinding[]> {
  const { rows } = await client.query<DueFinding>(
    // In random order, so an advisory that always fails cannot hold up the same ones every time.
    `SELECT id, cve, rule_id FROM findings
      WHERE (cve IS NOT NULL OR rule_id ILIKE 'GHSA-%')
        AND (enriched_at IS NULL OR enriched_at < now() - $1::interval)
      ORDER BY random()`,
    [RECHECK_AFTER],
  );
  return rows;
}

/**
 * npm audit reports a GitHub advisory and no CVE, so OSV tells us which CVE it is.
 * Findings OSV cannot answer for are left out, and stay due.
 */
async function resolveCves(due: DueFinding[], intel: IntelService): Promise<ResolvedFinding[]> {
  const advisoryIds = due.filter((finding) => !finding.cve).map((finding) => advisoryId(finding.rule_id));
  const cveByAdvisory = await lookUpAdvisories(new Set(advisoryIds), intel);
  return due.flatMap(({ id, cve, rule_id }) => {
    const knownCve = cve ?? cveByAdvisory.get(advisoryId(rule_id));
    return knownCve === undefined ? [] : [{ id, cve: knownCve }];
  });
}

async function lookUpAdvisories(ids: Set<string>, intel: IntelService): Promise<Map<string, string | null>> {
  const cveByAdvisory = new Map<string, string | null>();
  let failures = 0;
  for (const id of ids) {
    const lookup = await unlessDown(intel.osvVulnerability(id).then((advisory) => ({ advisory })));
    if (lookup) cveByAdvisory.set(id, findCve(lookup.advisory?.aliases));
    else failures++;
    if (failures === MAX_OSV_FAILURES) break;
  }
  return cveByAdvisory;
}

const findCve = (aliases: string[] = []) => aliases.find((alias) => alias.startsWith('CVE-')) ?? null;

/** We store advisory ids in capitals, but OSV only knows them in lower case after the prefix. */
const advisoryId = (ruleId: string) => `GHSA-${ruleId.slice('GHSA-'.length).toLowerCase()}`;

async function askSources(findings: ResolvedFinding[], intel: IntelService): Promise<Answers> {
  const cves = findings.map((finding) => finding.cve).filter((cve) => cve !== null);
  const [catalog, epss] = await Promise.all([unlessDown(intel.kevCatalog()), intel.epssScores(cves)]);
  const kev = catalog && new Map(catalog.value.entries.map((entry) => [entry.cve, entry]));
  return { kev, epss };
}

function toEnrichment({ id, cve }: ResolvedFinding, { kev, epss }: Answers): Enrichment {
  if (!cve) return { id, cve, kev: NOT_LISTED, epss: null, complete: true };
  return {
    id,
    cve,
    kev: kev && markFrom(kev.get(cve)),
    epss: epss.scores.get(cve) ?? null,
    complete: kev !== null && !epss.missing.has(cve),
  };
}

const NOT_LISTED: KevMark = { listed: false, ransomware: false };

const markFrom = (entry: KevEntry | undefined): KevMark =>
  entry ? { listed: true, ransomware: entry.ransomware } : NOT_LISTED;

/** The intel service answers 503 when a source is down and nothing is stored. */
async function unlessDown<T>(answer: Promise<T>): Promise<T | null> {
  try {
    return await answer;
  } catch (error) {
    if (error instanceof HttpError) return null;
    throw error;
  }
}

async function save(client: DbClient, enrichments: Enrichment[]): Promise<void> {
  await client.query(
    // An import may hold some of these rows. Skipping them avoids a deadlock, and
    // they stay due. Where a source gave no answer, the old value is kept.
    `WITH free AS (
       SELECT id FROM findings WHERE id = ANY($1::uuid[]) FOR NO KEY UPDATE SKIP LOCKED
     )
     UPDATE findings SET
            cve             = coalesce(findings.cve, new.cve),
            kev_listed      = coalesce(new.kev_listed, findings.kev_listed),
            kev_ransomware  = coalesce(new.kev_ransomware, findings.kev_ransomware),
            epss_score      = coalesce(new.epss_score, findings.epss_score),
            epss_percentile = coalesce(new.epss_percentile, findings.epss_percentile),
            enriched_at     = CASE WHEN new.complete THEN now() ELSE findings.enriched_at END
       FROM free
       JOIN unnest($1::uuid[], $2::text[], $3::boolean[], $4::boolean[], $5::numeric[], $6::numeric[], $7::boolean[])
            AS new (id, cve, kev_listed, kev_ransomware, epss_score, epss_percentile, complete) USING (id)
      WHERE findings.id = free.id`,
    [
      enrichments.map((enrichment) => enrichment.id),
      enrichments.map((enrichment) => enrichment.cve),
      enrichments.map((enrichment) => enrichment.kev?.listed),
      enrichments.map((enrichment) => enrichment.kev?.ransomware),
      enrichments.map((enrichment) => enrichment.epss?.score),
      enrichments.map((enrichment) => enrichment.epss?.percentile),
      enrichments.map((enrichment) => enrichment.complete),
    ],
  );
}
