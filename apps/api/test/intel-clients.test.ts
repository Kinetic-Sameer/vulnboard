import { describe, expect, it } from 'vitest';
import { z } from 'zod';
import { EpssClient } from '../src/intel/epss.js';
import { GithubAdvisoryClient } from '../src/intel/github-advisories.js';
import { KevClient } from '../src/intel/kev.js';
import { bestScore, NvdClient } from '../src/intel/nvd.js';
import { OsvClient } from '../src/intel/osv.js';
import { SourceClient, type SourceOptions } from '../src/intel/source-client.js';
import { fakeOutside, fixture, json, recorded, type Answer } from './intel-fakes.js';

describe('source client', () => {
  const setup = (answer: Answer, options: Partial<SourceOptions> = {}) => {
    const outside = fakeOutside(answer);
    const client = new SourceClient(
      { name: 'Test', baseUrl: 'https://source.test/v1', limit: { max: 100, windowMs: 1_000 }, ...options },
      outside.deps,
    );
    return { outside, get: () => client.request('/thing', z.object({ ok: z.boolean() })) };
  };

  it('retries a temporary failure with growing delays', async () => {
    let n = 0;
    const { outside, get } = setup(() => (++n < 3 ? json({}, 503) : json({ ok: true })));
    expect(await get()).toEqual({ ok: true });
    expect(outside.waits).toEqual([500, 1500]);
  });

  it('retries a dropped connection', async () => {
    let n = 0;
    const { get } = setup(() => {
      if (++n === 1) throw new TypeError('fetch failed');
      return json({ ok: true });
    });
    expect(await get()).toEqual({ ok: true });
  });

  it('waits as long as the source asks', async () => {
    let n = 0;
    const { outside, get } = setup(() => (++n === 1 ? json({}, 429, { 'retry-after': '6' }) : json({ ok: true })));
    await get();
    expect(outside.waits).toEqual([6_000]);
  });

  it('does not retry a request the source refused', async () => {
    const { outside, get } = setup(() => json({}, 404));
    await expect(get()).rejects.toMatchObject({ status: 404 });
    expect(outside.calls).toHaveLength(1);
  });

  it('gives up after its retries, then leaves the source alone for a while', async () => {
    const { outside, get } = setup(() => json({}, 500));
    await expect(get()).rejects.toThrow('answered 500');
    expect(outside.calls).toHaveLength(3);
    await expect(get()).rejects.toThrow('paused');
    expect(outside.calls).toHaveLength(3);

    outside.advance(30_000);
    outside.answer = () => json({ ok: true });
    expect(await get()).toEqual({ ok: true });
  });

  it('stays inside the rate limit, and refuses rather than waiting past its time budget', async () => {
    const limit = { max: 2, windowMs: 10_000 };
    const { outside, get } = setup(() => json({ ok: true }), { limit, budgetMs: 12_000 });
    await Promise.all([get(), get()]);
    expect(outside.waits).toEqual([]);
    await get();
    expect(outside.waits).toEqual([10_000]);

    const impatient = setup(() => json({ ok: true }), { limit, budgetMs: 5_000 });
    await impatient.get();
    await impatient.get();
    await expect(impatient.get()).rejects.toThrow('rate limit');
  });

  it('refuses answers that are too large, not JSON or the wrong shape', async () => {
    await expect(setup(() => json({ ok: true }), { maxBytes: 5 }).get()).rejects.toThrow('larger than 5 bytes');
    await expect(setup(() => new Response('<html>')).get()).rejects.toThrow('not JSON');
    await expect(setup(() => json({ ok: 'yes' })).get()).rejects.toThrow('unexpected answer at ok');
  });

  it('never follows a redirect, and always sets a timeout', async () => {
    const { outside, get } = setup(() => json({ ok: true }));
    await get();
    expect(outside.calls[0]!.init.redirect).toBe('error');
    expect(outside.calls[0]!.init.signal).toBeInstanceOf(AbortSignal);
  });
});

describe('KEV', () => {
  it('lists the newest entries first and flags ransomware use', async () => {
    const { version, entries } = await new KevClient(fakeOutside(recorded).deps).catalog();
    expect(version).toBe(fixture('kev').catalogVersion);
    const dates = entries.map((e) => e.dateAdded);
    expect(dates).toEqual([...dates].sort().reverse());
    expect(entries.find((e) => e.cve === 'CVE-2021-44228')).toMatchObject({ vendor: 'Apache', ransomware: true });
  });

  it('refuses an empty catalogue', async () => {
    const client = new KevClient(fakeOutside(() => json({ ...fixture('kev'), vulnerabilities: [] })).deps);
    await expect(client.catalog()).rejects.toThrow('unexpected answer');
  });
});

describe('EPSS', () => {
  it('turns the text scores into numbers and leaves out CVEs without one', async () => {
    const scores = await new EpssClient(fakeOutside(recorded).deps).scores(['CVE-2021-44228', 'CVE-1990-0001']);
    expect([...scores.keys()]).toEqual(['CVE-2021-44228']);
    expect(scores.get('CVE-2021-44228')!.score).toBeGreaterThan(0.9);
  });
});

describe('NVD', () => {
  it('returns the newest matches, although NVD lists the oldest first', async () => {
    const outside = fakeOutside(recorded);
    const { total, items } = await new NvdClient(outside.deps).search('openssl');
    expect(outside.calls.map((c) => c.url.searchParams.get('startIndex'))).toEqual([null, String(total - 20)]);
    expect(items).toHaveLength(20);
    expect(items[0]!.published > items[19]!.published).toBe(true);
    expect(items[0]!.published).toMatch(/^2026-12/);
  });

  it('asks once when every match fits on a page', async () => {
    const outside = fakeOutside(recorded);
    expect((await new NvdClient(outside.deps).search('path-to-regexp')).items).toHaveLength(3);
    expect(outside.calls).toHaveLength(1);
  });

  it('looks up a CVE id directly', async () => {
    const outside = fakeOutside(recorded);
    const { items } = await new NvdClient(outside.deps).search('cve-2021-44228');
    expect(outside.calls[0]!.url.searchParams.get('cveId')).toBe('CVE-2021-44228');
    expect(items[0]).toMatchObject({
      score: { version: '3.1', score: 10, severity: 'critical' },
      cwes: ['CWE-20', 'CWE-400', 'CWE-502', 'CWE-917'],
    });
  });

  it('keeps search text inside the query, whatever it contains', async () => {
    const outside = fakeOutside(recorded);
    await new NvdClient(outside.deps).search('x&cveId=CVE-1#@evil.test/..');
    const { url } = outside.calls[0]!;
    expect(url.origin + url.pathname).toBe('https://services.nvd.nist.gov/rest/json/cves/2.0');
    expect(url.searchParams.has('cveId')).toBe(false);
  });

  it('prefers CVSS v4.0, then v3.1, v3.0 and v2, and the primary score within a version', () => {
    const m = (baseScore: number, type = 'Primary') => ({ type, cvssData: { baseScore, baseSeverity: 'HIGH' } });
    const v2 = { type: 'Primary', cvssData: { baseScore: 2 }, baseSeverity: 'LOW' };
    const all = {
      cvssMetricV40: [m(4)],
      cvssMetricV31: [m(9, 'Secondary'), m(3.1)],
      cvssMetricV30: [m(3)],
      cvssMetricV2: [v2],
    };
    expect(bestScore(all)).toEqual({ version: '4.0', score: 4, severity: 'high' });
    expect(bestScore({ ...all, cvssMetricV40: [] })).toMatchObject({ version: '3.1', score: 3.1 });
    expect(bestScore({ ...all, cvssMetricV40: [], cvssMetricV31: [] })).toMatchObject({ version: '3.0' });
    const old = { cvssMetricV40: [], cvssMetricV31: [], cvssMetricV30: [] };
    expect(bestScore({ ...old, cvssMetricV2: [v2] })).toEqual({ version: '2.0', score: 2, severity: 'low' });
    expect(bestScore({ ...old, cvssMetricV2: [] })).toBeNull();
  });

  it('allows five calls in 30 seconds without a key and fifty with one', async () => {
    const callsBeforeWaiting = async (key?: string) => {
      const outside = fakeOutside(recorded);
      const client = new NvdClient(outside.deps, key);
      let n = 0;
      // The sixth or 51st call would wait 30 seconds, which is over the time budget.
      while (
        await client.search('path-to-regexp').then(
          () => true,
          () => false,
        )
      )
        n++;
      return { n, header: new Headers(outside.calls[0]!.init.headers).get('apikey') };
    };
    expect(await callsBeforeWaiting()).toEqual({ n: 5, header: null });
    expect(await callsBeforeWaiting('test-key')).toEqual({ n: 50, header: 'test-key' });
  });
});

describe('OSV', () => {
  it('reads an advisory and its CVE alias', async () => {
    const client = new OsvClient(fakeOutside(() => json(fixture('osv-vulnerability'))).deps);
    const advisory = await client.vulnerability('GHSA-jr5f-v2jv-69x6');
    expect(advisory!.aliases).toContain('CVE-2025-27152');
  });

  it('returns null for an unknown id', async () => {
    const client = new OsvClient(fakeOutside(() => json({ code: 5, message: 'Vulnerability not found' }, 404)).deps);
    expect(await client.vulnerability('GHSA-none')).toBeNull();
  });

  it('keeps an id inside the path', async () => {
    const outside = fakeOutside(() => json({}, 404));
    await new OsvClient(outside.deps).vulnerability('../query?x=1');
    expect(outside.calls[0]!.url.href).toBe('https://api.osv.dev/v1/vulns/..%2Fquery%3Fx%3D1');
  });

  it('matches answers to packages, including a clean one', async () => {
    const client = new OsvClient(fakeOutside(() => json(fixture('osv-batch'))).deps);
    const [axios, tslib] = await client.query([
      { name: 'axios', version: '1.7.0' },
      { name: 'tslib', version: '2.8.1' },
    ]);
    expect(axios).toContain('GHSA-jr5f-v2jv-69x6');
    expect(tslib).toEqual([]);
  });

  it('follows page tokens for the packages that have more', async () => {
    const outside = fakeOutside((_url, init) => {
      const { queries } = JSON.parse(String(init.body));
      return queries.length === 2
        ? json({ results: [{}, { vulns: [{ id: 'A' }], next_page_token: 'next' }] })
        : json({ results: [{ vulns: [{ id: queries[0].page_token }] }] });
    });
    const packages = [
      { name: 'a', version: '1.0.0' },
      { name: 'b', version: '1.0.0' },
    ];
    expect(await new OsvClient(outside.deps).query(packages)).toEqual([[], ['A', 'next']]);
  });
});

describe('GitHub advisories', () => {
  it('reads the example from the GitHub docs, and sends the token only when there is one', async () => {
    const outside = fakeOutside(() => json(fixture('github-advisory.example')));
    const advisory = await new GithubAdvisoryClient(outside.deps).advisory('GHSA-abcd-1234-efgh');
    expect(advisory).toMatchObject({ cve_id: 'CVE-2050-00000', severity: 'high' });
    await new GithubAdvisoryClient(outside.deps, 'test-token').advisory('GHSA-abcd-1234-efgh');
    const sent = outside.calls.map((c) => new Headers(c.init.headers).get('authorization'));
    expect(sent).toEqual([null, 'Bearer test-token']);
  });
});
