import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import type { ClientDeps } from '../src/intel/source-client.js';

export function fixture(name: string): any {
  return JSON.parse(readFileSync(fileURLToPath(new URL(`./fixtures/intel/${name}.json`, import.meta.url)), 'utf8'));
}

export const json = (body: unknown, status = 200, headers: Record<string, string> = {}) =>
  new Response(JSON.stringify(body), { status, headers });

export type Answer = (url: URL, init: RequestInit) => Response | Promise<Response>;

/** Stands in for the outside world: records every call, and its clock only moves when code waits. */
export function fakeOutside(answer: Answer) {
  const calls: { url: URL; init: RequestInit }[] = [];
  const waits: number[] = [];
  let clock = 1_000_000;
  const outside = {
    answer,
    calls,
    waits,
    advance: (ms: number) => void (clock += ms),
    deps: {
      fetch: async (input: string | URL | Request, init: RequestInit = {}): Promise<Response> => {
        const url = new URL(String(input));
        calls.push({ url, init });
        return outside.answer(url, init);
      },
      sleep: async (ms: number) => {
        waits.push(ms);
        clock += ms;
      },
      now: () => clock,
    } satisfies ClientDeps,
  };
  return outside;
}

/** Answers from the recorded fixtures. */
export const recorded: Answer = (url, init) => {
  switch (url.host) {
    case 'raw.githubusercontent.com':
      return json(fixture('kev'));
    case 'api.first.org': {
      const wanted = new Set(url.searchParams.get('cve')!.split(','));
      const all = [...fixture('epss').data, ...fixture('epss-samples').data];
      // Some CVEs are in both recordings.
      const data = [...new Map(all.map((score) => [score.cve, score])).values()];
      return json({ data: data.filter((score) => wanted.has(score.cve)) });
    }
    case 'api.osv.dev':
      return url.pathname.endsWith('/querybatch') ? osvBatch(init) : osvAdvisory(url);
    case 'api.pwnedpasswords.com':
      return new Response(fixture('pwned-range').body);
    case 'services.nvd.nist.gov':
      if (url.searchParams.has('cveId')) return json(fixture('nvd-cve'));
      if (url.searchParams.get('keywordSearch') === 'path-to-regexp') return json(fixture('nvd-search-small'));
      return json(fixture(url.searchParams.has('startIndex') ? 'nvd-search-last' : 'nvd-search-first'));
    default:
      throw new Error(`No fixture for ${url}`);
  }
};

function osvBatch(init: RequestInit): Response {
  const { queries } = JSON.parse(String(init.body)) as { queries: { package: { name: string }; version: string }[] };
  const answers = fixture('osv-lockfile').results;
  return json({ results: queries.map((query) => answers[`${query.package.name}@${query.version}`]) });
}

function osvAdvisory(url: URL): Response {
  const id = url.pathname.split('/').at(-1);
  const advisories = [...fixture('osv-lockfile').advisories, ...fixture('osv-samples')];
  const advisory = advisories.find((candidate) => candidate.id === id);
  if (!advisory) throw new Error(`No fixture for ${url}`);
  return json(advisory);
}
