import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import request from 'supertest';
import type { CveSearchResult, KevList, KevRanking } from '@vulnboard/contracts';
import { loadConfig } from '../src/config.js';
import { setupTestApp } from './helpers.js';
import { fakeOutside, fixture, json, recorded } from './intel-fakes.js';

const outside = fakeOutside(recorded);
let ctx: Awaited<ReturnType<typeof setupTestApp>>;

beforeAll(async () => {
  ctx = await setupTestApp(outside.deps);
});
afterAll(async () => {
  await ctx.db.end();
});
beforeEach(async () => {
  await ctx.db.query('TRUNCATE intel_cache');
  outside.answer = recorded;
  outside.calls.length = 0;
  // Past every pause and rate limit from the test before.
  outside.advance(3_600_000);
});

const get = async (path: string) => (await ctx.as('viewer')).get(`/api/intel${path}`);
const callsTo = (host: string) => outside.calls.filter((c) => c.url.host === host).length;
const down = () => json({}, 503);
const age = (interval: string) =>
  ctx.db.query('UPDATE intel_cache SET fetched_at = fetched_at - $1::interval', [interval]);

describe('GET /api/intel/kev', () => {
  it('needs a session', async () => {
    for (const path of ['/kev', '/kev/ranked', '/cves?q=openssl'])
      expect((await request(ctx.app).get(`/api/intel${path}`)).status).toBe(401);
    expect(outside.calls).toHaveLength(0);
  });

  it('returns the 20 newest entries, and fetches the catalogue once an hour', async () => {
    const first = (await get('/kev')).body as KevList;
    expect(first.items).toHaveLength(20);
    expect(first).toMatchObject({ catalogVersion: fixture('kev').catalogVersion, total: 111, stale: false });

    await get('/kev?limit=5');
    expect(outside.calls).toHaveLength(1);
    await age('61 minutes');
    await get('/kev');
    expect(outside.calls).toHaveLength(2);
  });

  it('makes one call for requests that arrive together', async () => {
    await Promise.all([get('/kev'), get('/kev'), get('/kev')]);
    expect(outside.calls).toHaveLength(1);
  });

  it('serves the last good copy, marked stale, when the source is down', async () => {
    await get('/kev');
    await age('2 hours');
    outside.answer = down;
    const res = await get('/kev');
    expect(res.status).toBe(200);
    expect(res.body).toMatchObject({ stale: true, total: 111 });
    expect(Date.now() - Date.parse(res.body.fetchedAt)).toBeGreaterThan(7_000_000);
  });

  it('answers 503 when the source is down and nothing is stored', async () => {
    outside.answer = down;
    const res = await get('/kev');
    expect(res.status).toBe(503);
    expect(res.body.error).toMatch(/not answering/);
  });

  it('checks the limit', async () => {
    expect((await get('/kev?limit=0')).status).toBe(400);
    expect((await get('/kev?limit=101')).status).toBe(400);
  });
});

describe('GET /api/intel/kev/ranked', () => {
  it('ranks the 100 newest by EPSS, in batches of 50, with unscored CVEs last', async () => {
    const body = (await get('/kev/ranked')).body as KevRanking;
    expect(body.items).toHaveLength(100);
    const scores = body.items.map((i) => i.epss?.score ?? -1);
    expect(scores).toEqual([...scores].sort((a, b) => b - a));
    expect(body.items.at(-1)!.epss).toBeNull();
    expect(body).toMatchObject({ stale: false, epssMissing: false });
    expect(callsTo('api.first.org')).toBe(2);

    // The unscored CVE is remembered too, so a second look asks nothing.
    await get('/kev/ranked');
    expect(callsTo('api.first.org')).toBe(2);
  });

  it('still lists the CVEs when EPSS is down, and says scores are missing', async () => {
    outside.answer = (url, init) => (url.host === 'api.first.org' ? down() : recorded(url, init));
    const res = await get('/kev/ranked');
    expect(res.status).toBe(200);
    expect(res.body.items).toHaveLength(100);
    expect(res.body).toMatchObject({ stale: false, epssMissing: true });
  });

  it('uses older scores when EPSS is down', async () => {
    await get('/kev/ranked');
    await age('13 hours');
    outside.answer = (url, init) => (url.host === 'api.first.org' ? down() : recorded(url, init));
    const body = (await get('/kev/ranked')).body as KevRanking;
    expect(body).toMatchObject({ stale: true, epssMissing: false });
    expect(body.items[0]!.epss).not.toBeNull();
  });
});

describe('GET /api/intel/cves', () => {
  it('finds CVEs and marks the exploited ones', async () => {
    const body = (await get('/cves?q=CVE-2021-44228')).body as CveSearchResult;
    expect(body.items[0]).toMatchObject({ id: 'CVE-2021-44228', kev: true });
    const other = (await get('/cves?q=path-to-regexp')).body as CveSearchResult;
    expect(other.items.map((i) => i.kev)).toEqual([false, false, false]);
  });

  it('treats the same words as the same search', async () => {
    await get('/cves?q=path-to-regexp');
    await get('/cves?q=%20PATH-to-regexp%20');
    expect(callsTo('services.nvd.nist.gov')).toBe(1);
  });

  it('works without the KEV marks when only that source is down', async () => {
    outside.answer = (url, init) => (url.host === 'raw.githubusercontent.com' ? down() : recorded(url, init));
    const res = await get('/cves?q=path-to-regexp');
    expect(res.status).toBe(200);
    expect(res.body.items[0].kev).toBeNull();
  });

  it('refuses short, long and unprintable searches', async () => {
    for (const q of ['', 'ab', '%20%20ab%20', 'x'.repeat(101), 'abc%00'])
      expect((await get(`/cves?q=${q}`)).status).toBe(400);
    expect(outside.calls).toHaveLength(0);
  });

  it('limits how often one person can search', async () => {
    const agent = await ctx.as('admin');
    const statuses: number[] = [];
    for (let i = 0; i < 31; i++) statuses.push((await agent.get('/api/intel/cves?q=path-to-regexp')).status);
    expect(statuses.slice(0, 30)).toEqual(Array(30).fill(200));
    expect(statuses[30]).toBe(429);
  });
});

describe('configuration', () => {
  it('treats empty keys as not set, and refuses one that cannot be a header', () => {
    const env = { ...process.env, NVD_API_KEY: '', GITHUB_TOKEN: ' ' };
    expect(loadConfig(env)).toMatchObject({ NVD_API_KEY: undefined, GITHUB_TOKEN: undefined });
    expect(() => loadConfig({ ...env, NVD_API_KEY: 'a\nb' })).toThrow('NVD_API_KEY');
  });
});
