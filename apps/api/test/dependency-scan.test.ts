import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import type { ImportResult } from '@vulnboard/contracts';
import { ORIGIN, sample, setupTestApp } from './helpers.js';
import { fakeOutside, fixture, json, recorded, type Answer } from './intel-fakes.js';

const SAMPLE = 'package-lock.sample.json';
const PRIVATE_PACKAGE = '@storefront/theme';
const ADVISORY_COUNT = 22;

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
  await ctx.db.query('TRUNCATE intel_cache, scans, findings CASCADE');
  outside.answer = recorded;
  outside.calls.length = 0;
  // Past every pause and rate limit from the test before.
  outside.advance(3_600_000);
});

async function importLockfile(report = sample(SAMPLE)) {
  const agent = await ctx.as('triager');
  return agent
    .post(`/api/projects/${ctx.project.id}/scans`)
    .set('Origin', ORIGIN)
    .send({ fileName: 'package-lock.json', report });
}

const countRows = async (table: 'scans' | 'findings') =>
  (await ctx.db.query(`SELECT count(*)::int AS count FROM ${table}`)).rows[0].count;

const isOsvPath =
  (part: string, answer: () => Response): Answer =>
  (url, init) =>
    url.host === 'api.osv.dev' && url.pathname.includes(part) ? answer() : recorded(url, init);

describe('importing a package-lock.json', () => {
  it('recognises it, and creates a finding for every advisory', async () => {
    const res = await importLockfile();
    expect(res.status).toBe(201);
    expect(res.body as ImportResult).toMatchObject({
      source: 'osv',
      created: ADVISORY_COUNT,
      updated: 0,
      packages: { checked: 87, skipped: 1 },
    });
  });

  it('only updates when the same lockfile is imported again', async () => {
    await importLockfile();
    const again = (await importLockfile()).body as ImportResult;
    expect(again).toMatchObject({ created: 0, reopened: 0, updated: ADVISORY_COUNT });
    expect(await countRows('findings')).toBe(ADVISORY_COUNT);
  });

  it('never sends the name of a package from a private registry', async () => {
    await importLockfile();
    const batch = outside.calls.find((call) => call.url.pathname === '/v1/querybatch')!;
    expect(String(batch.init.body)).toContain('"lodash"');
    for (const call of outside.calls) {
      expect(`${call.url.href} ${String(call.init.body)}`).not.toContain(PRIVATE_PACKAGE);
    }
  });

  it('skips withdrawn advisories', async () => {
    const lodash = fixture('osv-lockfile').advisories.find((a: { id: string }) => a.id === 'GHSA-35jh-r3h4-6jhm');
    outside.answer = isOsvPath(lodash.id, () => json({ ...lodash, withdrawn: '2026-12-31T00:00:00Z' }));
    expect((await importLockfile()).body).toMatchObject({ created: ADVISORY_COUNT - 1 });
  });

  it.each([
    ['the package check', '/querybatch'],
    ['one of the advisories', '/vulns/GHSA-29mw-wpgm-hmr9'],
  ])('imports nothing when OSV fails on %s', async (_step, path) => {
    outside.answer = isOsvPath(path, () => json({}, 503));
    const res = await importLockfile();
    expect(res.status).toBe(503);
    expect(res.body.error).toContain('nothing was imported');
    expect(await countRows('scans')).toBe(0);
    expect(await countRows('findings')).toBe(0);
  });

  it('refuses a lockfile with nothing it may check', async () => {
    const res = await importLockfile({ lockfileVersion: 3, packages: { '': { version: '1.0.0' } } });
    expect(res.status).toBe(422);
    expect(res.body.error).toContain('no packages from the public npm registry');
    expect(outside.calls).toHaveLength(0);
  });

  it('gets through more advisories than our own rate limit allows, on a second try', async () => {
    const ids = Array.from({ length: 350 }, (_, index) => `GHSA-test-${index}`);
    outside.answer = (url, init) => {
      if (url.pathname === '/v1/querybatch') return json({ results: [{ vulns: ids.map((id) => ({ id })) }] });
      if (url.host === 'api.osv.dev') return json({ id: decodeURIComponent(url.pathname.split('/').at(-1)!) });
      return recorded(url, init);
    };
    const resolved = 'https://registry.npmjs.org/old/-/old-1.0.0.tgz';
    const report = { lockfileVersion: 3, packages: { 'node_modules/old': { version: '1.0.0', resolved } } };
    expect((await importLockfile(report)).status).toBe(503);
    outside.advance(60_000);
    expect((await importLockfile(report)).body).toMatchObject({ created: 350 });
  });
});
