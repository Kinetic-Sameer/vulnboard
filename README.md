# VulnBoard

Import the results of your security scanners, de-duplicate them, and work through
what is left on a board with SLA deadlines.

![Board view](docs/screenshots/board.png)

Built entirely with AI (Claude), as an experiment in how far AI-assisted
development can take a full product.

Many teams run a scanner in CI and then do nothing with the
output, because each run produces the same 200 lines again and nobody can tell
what is new. VulnBoard takes reports from **npm audit**, **OWASP ZAP** and
**Trivy**, or an npm lockfile, turns them into one list of findings per project,
and remembers them between scans. A finding that disappears and comes back is
reopened, not duplicated. Each one has an owner, a status and a due date set by
its severity.

The overview panel is a separate **React** app loaded into the **Angular** host
at runtime, the way it would be inside a larger portal.

## What it does

- **Import** a JSON report by drag and drop. The tool is detected from the file
  shape. You get created / updated / reopened counts back.
- **Scan a lockfile**: drop in a `package-lock.json` and its packages are checked
  against OSV. No scanner needed, and private package names are never sent.
- **De-duplicate** by a fingerprint of tool, rule, component and location, so
  re-running the same scan changes nothing.
- **Triage** on a board (drag and drop, or a keyboard-friendly select) or in a
  filterable, paged table. Status changes follow a fixed workflow, and
  accepting a risk needs a written reason.
- **Track SLAs**: critical 7 days, high 30, medium 90, low 180. Overdue
  findings are flagged on the overview, the board and the table.
- **See what is being exploited**: findings in CISA's catalogue of exploited
  vulnerabilities carry a badge, and each CVE shows its chance of exploitation
  (EPSS). Filter or sort by it on the board and in the table.
- **Fix guidance**: each finding says what to do about its kind of weakness, and the
  same advice is on the public `/weaknesses` page.
- **Threat intelligence** on its own page: the newest entries in CISA's Known
  Exploited Vulnerabilities catalogue, a CVE search, and exploited CVEs ranked by
  how likely they are to be exploited again.
- **Audit trail**: every status change, assignment, reopen and comment is kept
  on the finding.
- **Roles**: viewers read, triagers import and change findings, admins create
  projects.

| Overview (React remote) | Findings | Finding detail |
| --- | --- | --- |
| ![Overview](docs/screenshots/overview.png) | ![Findings](docs/screenshots/findings.png) | ![Detail](docs/screenshots/detail.png) |

![Threat intel page](docs/screenshots/intel.png)

## Stack

| | |
| --- | --- |
| Front end | Angular 22 (standalone, zoneless, signals, `httpResource`, NgRx SignalStore on one page), SSR for public pages, CDK drag and drop, SCSS |
| Micro-frontend | React 19 + Vite library build, mounted into a shadow root through a typed `mount()` contract |
| API | Node 22, Express 5, zod, `pg`, argon2id, `jose`, helmet, pino |
| Database | PostgreSQL 16, plain SQL migrations, a view for SLA status |
| Tests | Vitest (API against a real Postgres, Angular via `ng test`, React remote) |
| Delivery | Docker multi-stage build, nginx edge, Compose, GitHub Actions, CodeQL, Dependabot, Trivy image scan |

## Architecture

```mermaid
flowchart LR
  browser([Browser]) --> edge[nginx]
  edge -- "/api" --> api[Express API]
  edge -- "/remotes" --> remote[(React remote bundle)]
  edge -- "pages" --> web[Angular SSR]
  api --> db[(PostgreSQL)]
  api --> intel[CISA KEV, NVD, EPSS,<br/>OSV, GitHub advisories,<br/>Pwned Passwords]
```

It is an npm workspaces monorepo:

```
packages/contracts   shared types, the status workflow, the remote mount contract
apps/api             REST API
apps/web             Angular host
apps/risk-summary    React remote
db/migrations        SQL
samples              example reports for each scanner
docs                 architecture notes and decision records
```

More detail in [docs/architecture.md](docs/architecture.md), and the reasoning
behind the main choices in [docs/decisions](docs/decisions):

1. [Hybrid rendering, and a CSP nonce per response](docs/decisions/0001-hybrid-rendering-and-csp.md)
2. [De-duplicate findings by fingerprint](docs/decisions/0002-fingerprint-dedupe.md)
3. [The risk summary is a React micro-frontend](docs/decisions/0003-micro-frontends.md)
4. [Threat intelligence goes through the API, with a cache](docs/decisions/0004-threat-intel-proxy-and-cache.md)
5. [Findings are marked as exploited after the import, not during it](docs/decisions/0005-exploitability-enrichment.md)
6. [A lockfile is checked against OSV during the import](docs/decisions/0006-lockfile-scan.md)
7. [New passwords are checked against Pwned Passwords](docs/decisions/0007-breached-passwords.md)

## Security

A tool for tracking vulnerabilities should not add its own, so this got more
attention than anything else:

- **No `'unsafe-inline'`.** The SSR server issues a fresh nonce per response
  and passes it to Angular with `ngCspNonce`. The React remote uses
  constructable stylesheets, so it needs no inline styles either. The API sends
  `default-src 'none'`.
- **Sessions** are a short-lived JWT in an `httpOnly`, `SameSite=Strict` cookie
  scoped to `/api`. Nothing is kept in `localStorage`.
- **CSRF**: `SameSite=Strict` plus an Origin allow-list on every API request.
- **Passwords** are hashed with argon2id. A login with an unknown email still
  runs a hash, so response time does not reveal which accounts exist. Login is
  rate limited.
- **Breached passwords** are refused when someone changes theirs. Only the first 5
  characters of a SHA-1 hash are sent to Pwned Passwords.
- **Input**: every body, query and route parameter goes through a zod schema.
  SQL is parameterised throughout, and the search box escapes `LIKE` wildcards.
  Report size and finding count are capped.
- **Outside sources** are called only by the API, on hosts fixed in code, with no
  redirects, a size limit and a checked response. API keys never reach the
  browser.
- **Remotes** are only loaded from the same origin, even if the manifest is
  edited.
- **Containers** run as non-root with read-only file systems and
  `no-new-privileges`. CI scans the API image with Trivy and the code with
  CodeQL.

Found something? Please open a private security advisory on the repository
rather than an issue.

## Running it

You need Node 22 and PostgreSQL 16, or just Docker.

### With Docker

```bash
cp .env.example .env          # then set JWT_SECRET and the passwords
docker compose up --build

# optional demo data (uses DEMO_PASSWORD from .env, 12+ characters)
docker compose exec api node apps/api/dist/db/seed.js
```

Open http://localhost:8080.

### Locally

```bash
npm install
cp .env.example .env          # point DATABASE_URL at your Postgres
npm run build -w packages/contracts
npm run db:migrate
npm run db:seed               # optional demo data

npm run dev:api               # http://localhost:3000
npm run dev:remote            # http://localhost:4301
npm run dev:web               # http://localhost:4200
```

The demo seed creates `admin@`, `triager@` and `viewer@vulnboard.local`, all
with the `DEMO_PASSWORD` from `.env`, and one project with the three sample
reports already imported and some history on them.

To try an import yourself, sign in as the triager and drop any file from
`samples/` on the Import page. Importing the same file twice shows the
de-duplication: everything is "updated", nothing is "created".

### On a server

The public demo runs on a home Ubuntu server behind a Cloudflare Tunnel. The
server keeps a clone of this repo, checks GitHub every few minutes, and only
deploys commits whose CI has passed, with automatic rollback if the new
version is unhealthy. No inbound ports, no self-hosted runner. Setup, timers
and hardening are in [deploy/README.md](deploy/README.md).

### Tests

```bash
npm test                      # all three apps
npm run typecheck
npm run lint                  # readability rules, see docs/code-style.md
npm run format:check
```

The API tests run against a real Postgres. They default to a database called
`vulnboard_test` on localhost; set `DATABASE_URL` to use another. The setup
drops and recreates the schema, so it refuses to run unless the database name
ends in `_test`. They cover the importers, the
threat intelligence sources (from recorded answers, never the network), the
status workflow, role checks, the Origin check, optimistic concurrency and
re-import behaviour.

## Plugging the overview into another app

The remote is one ES module with a single export. Any host, Angular or not, can
use it:

```ts
import type { MountFn, RiskSummaryProps } from '@vulnboard/contracts';

const { mount } = (await import('/remotes/risk-summary/risk-summary.js')) as {
  mount: MountFn<RiskSummaryProps>;
};

const panel = mount(document.querySelector('#risk')!, { summary, theme: 'light' });
panel.update({ summary: newSummary });   // when the data changes
panel.unmount();                         // when the host view goes away
```

In this repo the Angular side of that is `RemoteHost`
(`apps/web/src/app/components/remote-host.ts`), and the URL comes from
`public/remotes.json`, so the remote can be redeployed without rebuilding the
host.

## Trade-offs and what I would do next

- **Cross-tool duplicates.** The same CVE found by npm audit and Trivy is two
  findings, because the tool is part of the fingerprint. Next step: group by
  CVE or GHSA id and show them as one issue with two sources.
- **Auto-resolve.** A finding missing from a later full scan is not closed
  automatically. That needs the scan to say whether it was complete, so I left
  it manual for now.
- **Shared dependencies.** The remote ships its own React (about 70 kB
  gzipped). With more remotes I would move to Native Federation and share it.
- **End-to-end tests.** I checked the main flows in a real browser by hand. A
  Playwright suite for sign-in, import and the board is the next thing I want
  to add.
- **Multi-tenancy.** Projects exist, but every user sees every project. Per
  project membership would be the first change for real use.
- **More importers.** SARIF would cover Semgrep, CodeQL and most SAST tools in
  one go.

## Changelog

Work towards v1.0.0 is planned in the
[sprint milestone](https://github.com/Kinetic-Sameer/vulnboard/milestone/1), one
issue and one pull request a day.

- **Day 1:** Alpine security fixes in every image, so the image scan passes
  again, and updated GitHub Actions, nginx and npm packages.
- **Day 2:** Threat intelligence in the API: CISA KEV, NVD, EPSS, OSV and GitHub
  advisories, with rate limits, retries and a cache that outlives an outage.
- **Day 3:** Threat intel page: CVE search as you type, the newest exploited
  vulnerabilities, and a ranking by chance of exploitation.
- **Readability:** Folders by role in every app, shorter functions, clearer names,
  and a CI check that keeps them that way.
- **Day 4:** Findings show whether they are known to be exploited and how likely
  that is, with a filter, a sort order and a count on the overview.
- **Day 5:** Import a `package-lock.json`, checked against OSV.
- **Day 6, part 1:** Advice on how to fix each finding, a public weakness guide, and a
  change-password page that refuses breached passwords.

## Licence

MIT
