# 0004: Threat intelligence goes through the API, with a cache in Postgres

Status: accepted

## Context

Severity says how bad a vulnerability could be, not whether anyone is using it.
Free public sources answer that: CISA's Known Exploited Vulnerabilities (KEV)
catalogue, FIRST's EPSS scores, NVD, OSV and GitHub's advisories.

Most of them allow calls from a browser, but that would mean opening
`connect-src` to five more hosts, and an NVD key could not be used without
showing it to every visitor. NVD also allows only 5 requests in 30 seconds
without a key, so each visitor's search would count against a tiny allowance.

## Decision

Only the API calls outside sources. The browser asks `/api/intel`, and the
Content Security Policy stays at `connect-src 'self'`.

Every source goes through one `SourceClient`:

- The host is fixed in code. User input is only ever an encoded query value or
  path segment, and redirects are refused.
- Each source has its own rate limit. A call that would have to wait past its
  time budget of 20 seconds fails instead.
- Rate limit answers, server errors and dropped connections are retried with
  growing delays. After the last try the source is left alone for 30 seconds.
- Answers are size limited and checked with zod before anything is stored.

Answers are kept in one table, `intel_cache`:

| Source | Kept for |
| --- | --- |
| KEV catalogue | 1 hour |
| NVD searches | 1 hour |
| EPSS, per CVE | 12 hours (it is published daily) |
| OSV and GitHub advisories, per id | 24 hours |

An old answer is only replaced by a good new one. When a source is down the last
good copy is served with `stale: true`, so the page can say so.

## Details worth knowing

- **KEV comes from CISA's GitHub mirror**, not cisa.gov. It is the same file,
  published by CISA.
- **NVD lists the oldest matches first and cannot sort.** A search with more than
  20 matches makes a second call for the last page, so people see this year's
  CVEs and not those from 1999.
- **An empty KEV catalogue is refused.** It would mean a broken file, and storing
  it would quietly remove every warning.

## Alternatives

- Calls from the browser. Rejected for the reasons above.
- A cache in memory. It would be empty after every deploy, which is just when an
  outage hurts most.
- Redis. One more service to run and secure, for a few hundred small rows.

## Consequences

- The API container now needs outbound HTTPS. Before this it needed none.
- Rate limits are counted per API process. Two instances could together go over a
  source's limit; they would then be told to slow down, and would.
- Tests use recorded answers and never call the network. If a source changes its
  format, the log shows which field was unexpected, and
  `npm run fixtures:intel -w apps/api` records new ones.
