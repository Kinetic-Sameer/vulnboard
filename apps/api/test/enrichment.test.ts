import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { pino } from 'pino';
import type { Finding, ImportResult, Page, RiskSummary } from '@vulnboard/contracts';
import { createServices } from '../src/app.js';
import { loadConfig } from '../src/config.js';
import { ORIGIN, sample, setupTestApp } from './helpers.js';
import { fakeOutside, fixture, json, recorded, type Answer } from './intel-fakes.js';

const KEV_HOST = 'raw.githubusercontent.com';
const EPSS_HOST = 'api.first.org';
const OSV_HOST = 'api.osv.dev';
const EXPLOITED_CVE = 'CVE-2025-29927';

const outside = fakeOutside(recorded);
let ctx: Awaited<ReturnType<typeof setupTestApp>>;

beforeAll(async () => {
  ctx = await setupTestApp(outside.deps);
});
afterAll(async () => {
  await ctx.enricher.run();
  await ctx.db.end();
});
beforeEach(async () => {
  await ctx.enricher.run();
  await ctx.db.query('TRUNCATE intel_cache, findings CASCADE');
  outside.answer = recorded;
  outside.calls.length = 0;
  // Past every pause and rate limit from the test before.
  outside.advance(3_600_000);
});

/** Everything works except the named hosts. */
const down =
  (...hosts: string[]): Answer =>
  (url, init) =>
    hosts.includes(url.host) ? json({}, 503) : recorded(url, init);

async function importSample(fileName: string): Promise<ImportResult> {
  const agent = await ctx.as('triager');
  const res = await agent
    .post(`/api/projects/${ctx.project.id}/scans`)
    .set('Origin', ORIGIN)
    .send({ fileName, report: sample(fileName) });
  expect(res.status).toBe(201);
  // Joins the run the import started, and waits for it.
  await ctx.enricher.run();
  return res.body as ImportResult;
}

async function findings(query: Record<string, string> = {}): Promise<Finding[]> {
  const res = await (await ctx.as('viewer')).get('/api/findings').query(query);
  expect(res.status).toBe(200);
  return (res.body as Page<Finding>).items;
}

const makeEverythingOld = async () => {
  await ctx.db.query("UPDATE findings SET enriched_at = enriched_at - interval '2 hours'");
  await ctx.db.query("UPDATE intel_cache SET fetched_at = fetched_at - interval '2 hours'");
};

describe('enrichment after an import', () => {
  it('marks the CVEs CISA lists, and adds EPSS scores', async () => {
    await importSample('trivy-image.json');
    const all = await findings();
    expect(all.filter((finding) => finding.exploitability.exploited).map((finding) => finding.cve)).toEqual([
      EXPLOITED_CVE,
    ]);
    const nextjs = all.find((finding) => finding.cve === EXPLOITED_CVE)!;
    expect(nextjs.exploitability).toMatchObject({ ransomware: false, epssScore: 0.99026, epssPercentile: 0.99932 });
    expect(all.every((finding) => finding.exploitability.checkedAt !== null)).toBe(true);
  });

  it('changes nothing when the same report is imported again', async () => {
    await importSample('trivy-image.json');
    const marks = async () => (await findings()).map((finding) => [finding.id, finding.cve, finding.exploitability]);
    const before = await marks();
    expect(await importSample('trivy-image.json')).toMatchObject({ created: 0, reopened: 0, updated: 8 });
    expect(await marks()).toEqual(before);
  });

  it('finds the CVE for an npm advisory through OSV, and keeps it on the next import', async () => {
    await importSample('npm-audit.json');
    const axios = async () => (await findings({ q: 'axios' }))[0]!;
    expect(await axios()).toMatchObject({ cve: 'CVE-2025-27152', exploitability: { epssScore: 0.00775 } });
    await importSample('npm-audit.json');
    expect((await axios()).cve).toBe('CVE-2025-27152');
  });

  it('has nothing to look up for findings with no CVE or advisory', async () => {
    await importSample('zap-baseline.json');
    expect(outside.calls).toHaveLength(0);
    expect((await findings())[0]!.exploitability.checkedAt).toBeNull();
  });
});

describe('enrichment when sources are down', () => {
  it('still imports, and catches up on a later run', async () => {
    outside.answer = down(KEV_HOST, EPSS_HOST, OSV_HOST);
    expect((await importSample('trivy-image.json')).created).toBe(8);
    expect((await importSample('npm-audit.json')).created).toBe(6);
    expect((await findings()).some((finding) => finding.exploitability.checkedAt)).toBe(false);

    outside.answer = recorded;
    outside.advance(3_600_000);
    await ctx.enricher.run();
    const all = await findings();
    expect(all.every((finding) => finding.cve && finding.exploitability.checkedAt)).toBe(true);
    expect(await findings({ exploited: 'true' })).toHaveLength(1);
  });

  it('saves what it learned, and asks again for the rest', async () => {
    outside.answer = down(EPSS_HOST);
    await importSample('trivy-image.json');
    const [nextjs] = await findings({ exploited: 'true' });
    expect(nextjs!.exploitability).toMatchObject({ exploited: true, epssScore: null, checkedAt: null });
  });

  it('keeps the last known marks', async () => {
    await importSample('trivy-image.json');
    await ctx.db.query('TRUNCATE intel_cache');
    await makeEverythingOld();
    outside.answer = down(KEV_HOST, EPSS_HOST);
    outside.advance(3_600_000);
    await ctx.enricher.run();
    const [nextjs] = await findings({ exploited: 'true' });
    expect(nextjs!.exploitability.epssScore).toBe(0.99026);
  });
});

describe('enrichment on a schedule', () => {
  it('picks up a new version of the KEV catalogue', async () => {
    await importSample('trivy-image.json');
    await makeEverythingOld();
    const entry = { ...fixture('kev').vulnerabilities[0], cveID: 'CVE-2024-6119', knownRansomwareCampaignUse: 'Known' };
    outside.answer = (url, init) =>
      url.host === KEV_HOST
        ? json({ ...fixture('kev'), catalogVersion: 'next', vulnerabilities: [entry] })
        : recorded(url, init);
    await ctx.enricher.run();
    const exploited = await findings({ exploited: 'true' });
    expect(exploited.map((finding) => [finding.cve, finding.exploitability.ransomware])).toEqual([
      ['CVE-2024-6119', true],
    ]);
  });

  it('asks nothing when every finding was checked recently', async () => {
    await importSample('trivy-image.json');
    await ctx.db.query('TRUNCATE intel_cache');
    outside.calls.length = 0;
    await ctx.enricher.run();
    expect(outside.calls).toHaveLength(0);
  });

  it('runs in one API instance at a time', async () => {
    await importSample('trivy-image.json');
    await ctx.db.query('TRUNCATE intel_cache');
    await makeEverythingOld();
    outside.calls.length = 0;
    const other = fakeOutside(recorded);
    const secondInstance = createServices(loadConfig(), ctx.db, pino({ level: 'silent' }), other.deps);
    await Promise.all([ctx.enricher.run(), secondInstance.enricher.run()]);
    const catalogueCalls = [...outside.calls, ...other.calls].filter((call) => call.url.host === KEV_HOST);
    expect(catalogueCalls).toHaveLength(1);
  });
});

describe('using exploitability', () => {
  it('sorts exploited findings first, then by EPSS score', async () => {
    await importSample('trivy-image.json');
    const cves = (await findings({ sort: 'exploitability' })).map((finding) => finding.cve);
    expect(cves.slice(0, 4)).toEqual([EXPLOITED_CVE, 'CVE-2024-6119', 'CVE-2024-9143', 'CVE-2024-5535']);
  });

  it('counts open exploited findings in the summary', async () => {
    await importSample('trivy-image.json');
    const summary = async () => (await (await ctx.as('viewer')).get('/api/summary')).body as RiskSummary;
    expect((await summary()).exploited).toBe(1);
    await ctx.db.query("UPDATE findings SET status = 'fixed', resolved_at = now() WHERE kev_listed");
    expect((await summary()).exploited).toBe(0);
  });
});
