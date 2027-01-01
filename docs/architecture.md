# Architecture

```mermaid
flowchart LR
  browser([Browser])
  subgraph edge [nginx :8080]
    direction TB
    r1["/api/*"]
    r2["/remotes/*"]
    r3["everything else"]
  end
  browser --> edge
  r1 --> api["Express API<br/>(Node 22)"]
  r2 --> static[("risk-summary.js<br/>React remote")]
  r3 --> web["Angular SSR server<br/>(nonce CSP)"]
  api --> db[("PostgreSQL 16")]
  api --> intel["CISA KEV, NVD, EPSS,<br/>OSV, GitHub advisories,<br/>Pwned Passwords"]
  web -. "browser loads remote at runtime" .-> static
```

## Packages

| Path | What it is |
| --- | --- |
| `packages/contracts` | Types and rules shared by every app: severities, statuses, the status state machine, API shapes, the micro-frontend mount contract. |
| `apps/api` | Express 5 REST API. Auth, scan import, findings, summary, threat intelligence. |
| `apps/web` | Angular 22 host. SSR for public pages, client rendering behind sign-in. |
| `apps/risk-summary` | React 19 remote, built as one ES module. |
| `db/migrations` | Plain SQL, applied in order under a Postgres advisory lock. |
| `samples` | Real-shaped reports from npm audit, OWASP ZAP and Trivy, and a lockfile. |

How the code inside each app is laid out is in [code-style.md](code-style.md).

## Request flow: importing a scan

1. The user drops a report on the Import page. The web app guesses the tool
   with `detectSource` (shared from contracts) and pre-selects it.
2. `POST /api/projects/:id/scans` with the parsed JSON. Body limit 5 MB,
   `triager` role or higher, Origin checked.
3. The matching importer validates the shape with zod and normalises each
   issue: severity, CWE, CVSS, component, location, rule id.
4. The scans service fingerprints each finding and upserts them in one
   transaction (see ADR 0002).
5. The response gives created, updated and reopened counts; the board and the
   overview refetch.
6. In the background, the findings are marked with what is known about their
   exploitation (see below).

### A package-lock.json

A lockfile holds no findings, so `dependency-scan.service.ts` replaces step 3: list
the packages that came from the public npm registry, ask OSV about them, and turn
each advisory into a finding. If OSV does not answer in full, the import stops with
a 503 and nothing is saved. See ADR 0006.

## Threat intelligence

`/api/intel` answers from outside sources, for viewers and above:

| Route | Returns |
| --- | --- |
| `GET /kev?limit=20` | The newest entries in CISA's catalogue of exploited CVEs |
| `GET /kev/ranked` | The 100 newest of those, highest EPSS score first |
| `GET /cves?q=openssl` | The 20 newest matches in NVD, or one CVE by id, with exploited ones marked |

The code is in `apps/api/src/intel`: one small client per source, a shared
`SourceClient` for limits, retries and checks, and `IntelService`, which reads
and fills the `intel_cache` table. Every answer carries `fetchedAt` and `stale`.
OSV and GitHub have clients but no route. OSV checks lockfiles and matches npm
advisories to CVEs; the GitHub client is not used yet. See ADR 0004.

The page is `apps/web/src/app/features/intel`, loaded only when it is opened. It
is the one page that uses NgRx SignalStore. The other pages load one thing each,
which `httpResource` does well. This one has three independent loads and a search
that has to wait for a pause in typing, drop answers that arrive too late and
search at once on Enter. The store keeps that in one place, away from the
template. It lives as long as the page does, so nothing is shared across the app.

- A search starts 500 ms after the last key, from 3 characters.
- Each panel loads, fails and retries by itself, so one source being down does
  not blank the page.
- When the API answers from an old copy (`stale`), the panel says so.

## Exploitability of findings

`EnricherService` (`apps/api/src/services/enricher.service.ts`) decides when to
run: when the API starts, after every import and every five minutes, in one
instance at a time. `enrichment.ts` next to it does the work: find the findings
that are due, look up missing CVEs in OSV, ask KEV and EPSS, save. An import never
waits for it, and a source that is down only delays the marks. See ADR 0005.

`GET /api/findings` takes `exploited=true` and `sort=exploitability`: exploited
first, then the highest EPSS score, then severity. `GET /api/summary` counts the
open exploited findings.

## Fix guidance

`constants/weakness-guide.ts` in the web app holds advice for each CWE. The "How to
fix" panel on a finding looks its CWE up there, and the public `/weaknesses` page lists
all of it. The page is the only prerendered one (ADR 0001).

## Finding lifecycle

```mermaid
stateDiagram-v2
  [*] --> new
  new --> triaged
  new --> false_positive
  triaged --> in_progress
  triaged --> accepted_risk
  triaged --> false_positive
  in_progress --> fixed
  in_progress --> triaged
  fixed --> triaged: reappears in a scan (reopened)
  accepted_risk --> triaged
  false_positive --> triaged
```

The same `TRANSITIONS` table drives the API check and which columns the board
lets you drop a card on. Moving to `accepted_risk` needs a note. Every change
writes a `finding_events` row, so the detail page shows who did what and when.

## SLA

`sla_policies` holds days per severity (critical 7, high 30, medium 90,
low 180, info 365). The `finding_overview` view adds `due_at` and an `overdue`
flag so the API never works that out in application code.

## Auth

- Passwords: argon2id. Unknown emails are checked against a dummy hash, so a
  failed login takes the same time whether or not the account exists.
- Session: a JWT (HS256, 8 hours) in an `httpOnly`, `SameSite=Strict`,
  `Secure` (in production) cookie. Nothing in `localStorage`.
- CSRF: `SameSite=Strict` plus an Origin allow-list on every `/api` request
  that changes state.
- Roles: `viewer` < `triager` < `admin`, checked per route.
- Login is rate limited (10 attempts per 15 minutes per IP).
- `POST /api/auth/password` changes a password. It needs the current one, refuses
  breached ones and is off in the public demo. See ADR 0007.
