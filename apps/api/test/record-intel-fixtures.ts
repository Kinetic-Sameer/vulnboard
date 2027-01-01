/**
 * Records the fixtures in test/fixtures/intel from the real sources:
 *   npm run fixtures:intel -w apps/api
 * Entries and fields we do not read are cut to keep the files small. Nothing else is changed.
 * The tests never call the network, so run this only when a source changes its format.
 */
import { createHash } from 'node:crypto';
import { readFile, writeFile } from 'node:fs/promises';
import { parseLockfile } from '../src/importers/lockfile.js';

type Json = Record<string, any>;

async function get(url: string, body?: unknown): Promise<Json> {
  const res = await fetch(url, body ? { method: 'POST', body: JSON.stringify(body) } : {});
  if (!res.ok) throw new Error(`${url} answered ${res.status}`);
  return (await res.json()) as Json;
}
const save = (name: string, data: unknown) =>
  writeFile(new URL(`./fixtures/intel/${name}.json`, import.meta.url), `${JSON.stringify(data, null, 2)}\n`);

// KEV: the 110 newest entries, plus Log4Shell.
const kev = await get('https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json');
const newest = [...kev['vulnerabilities']].sort((a, b) => b.dateAdded.localeCompare(a.dateAdded)).slice(0, 110);
const log4shell = kev['vulnerabilities'].find((v: Json) => v['cveID'] === 'CVE-2021-44228');
await save('kev', { ...kev, vulnerabilities: [...newest, log4shell] });

// EPSS: every CVE above, 100 at a time.
const cves = [...newest, log4shell].map((v) => v.cveID as string);
const epss = await get(`https://api.first.org/data/v1/epss?cve=${cves.slice(0, 100).join(',')}`);
const rest = await get(`https://api.first.org/data/v1/epss?cve=${cves.slice(100).join(',')}`);
await save('epss', { ...epss, total: epss['total'] + rest['total'], data: [...epss['data'], ...rest['data']] });

// NVD: one CVE, a search that fits on a page, and the first and last page of one that does not.
const nvd = async (name: string, query: string) => {
  const page = await get(`https://services.nvd.nist.gov/rest/json/cves/2.0?${query}`);
  page['vulnerabilities'] = page['vulnerabilities'].map(({ cve }: Json) => ({
    cve: {
      id: cve.id,
      published: cve.published,
      lastModified: cve.lastModified,
      vulnStatus: cve.vulnStatus,
      descriptions: cve.descriptions.filter((d: Json) => d['lang'] === 'en'),
      metrics: cve.metrics,
      weaknesses: cve.weaknesses,
    },
  }));
  await save(name, page);
  return page;
};
await nvd('nvd-cve', 'cveId=CVE-2021-44228');
await nvd('nvd-search-small', 'keywordSearch=path-to-regexp&resultsPerPage=20');
const first = await nvd('nvd-search-first', 'keywordSearch=openssl&resultsPerPage=20');
await nvd('nvd-search-last', `keywordSearch=openssl&resultsPerPage=20&startIndex=${first['totalResults'] - 20}`);

// OSV: the axios advisory in samples/npm-audit.json, and a batch with a clean package.
await save('osv-vulnerability', await get('https://api.osv.dev/v1/vulns/GHSA-jr5f-v2jv-69x6'));
await save(
  'osv-batch',
  await get('https://api.osv.dev/v1/querybatch', {
    queries: [
      { package: { name: 'axios', ecosystem: 'npm' }, version: '1.7.0' },
      { package: { name: 'tslib', ecosystem: 'npm' }, version: '2.8.1' },
    ],
  }),
);

// The findings in samples/: which CVE each npm advisory is, and the EPSS score of every CVE.
const sample = async (name: string) =>
  JSON.stringify(JSON.parse(await readFile(new URL(`../../../samples/${name}`, import.meta.url), 'utf8')));
const advisories = [...new Set((await sample('npm-audit.json')).match(/GHSA(-[a-z0-9]{4}){3}/g))];
const resolved = [];
for (const id of advisories) {
  const { summary, aliases } = await get(`https://api.osv.dev/v1/vulns/${id}`);
  resolved.push({ id, summary, aliases });
}
await save('osv-samples', resolved);
const sampleCves = new Set([
  ...(await sample('trivy-image.json')).match(/CVE-\d{4}-\d{4,}/g)!,
  ...resolved.flatMap((v) => v.aliases as string[]).filter((alias) => alias.startsWith('CVE-')),
]);
await save('epss-samples', await get(`https://api.first.org/data/v1/epss?cve=${[...sampleCves].join(',')}`));

// What OSV says about every public package in the sample lockfile.
const { public: packages } = parseLockfile(JSON.parse(await sample('package-lock.sample.json')));
const queries = packages.map(({ name, version }) => ({ package: { name, ecosystem: 'npm' }, version }));
const batch = await get('https://api.osv.dev/v1/querybatch', { queries });
const ids = new Set(batch['results'].flatMap((result: Json) => (result['vulns'] ?? []).map((v: Json) => v['id'])));
const found = [];
for (const id of ids) {
  const { summary, details, aliases, withdrawn, affected, database_specific } = await get(
    `https://api.osv.dev/v1/vulns/${id}`,
  );
  const ranges = affected.map((entry: Json) => ({ package: entry['package'], ranges: entry['ranges'] }));
  found.push({ id, summary, details, aliases, withdrawn, affected: ranges, database_specific });
}
await save('osv-lockfile', {
  // Keyed by package, so the tests can answer any question about them.
  results: Object.fromEntries(packages.map((p, index) => [`${p.name}@${p.version}`, batch['results'][index]])),
  advisories: found,
});

// Pwned Passwords: the first lines for a password everyone knows, its own line, and some padding.
const hash = createHash('sha1').update('password1234').digest('hex').toUpperCase();
const range = await fetch(`https://api.pwnedpasswords.com/range/${hash.slice(0, 5)}`, {
  headers: { 'add-padding': 'true' },
});
const lines = (await range.text()).split('\r\n');
const isPadding = (line: string) => line.endsWith(':0');
await save('pwned-range', {
  prefix: hash.slice(0, 5),
  body: [
    ...lines.filter((line) => !isPadding(line)).slice(0, 20),
    lines.find((line) => line.startsWith(hash.slice(5)))!,
    ...lines.filter(isPadding).slice(0, 3),
  ].join('\r\n'),
});
