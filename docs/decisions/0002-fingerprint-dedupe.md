# 0002: De-duplicate findings by fingerprint

Status: accepted

## Context

The same scanner runs on every build. If every import created new rows, the
board would fill with copies and nobody could tell whether a vulnerability was
new, still there, or back after a fix.

## Decision

Each importer normalises its tool's report into one shape, then the API
computes `sha256(source, ruleId, component, location)`. Severity and title are
left out on purpose: tools re-score and re-word advisories, and that should
update the existing finding, not create a second one.

`findings` has a unique index on `(project_id, fingerprint)`. The import runs in
one transaction:

1. `SELECT … FOR UPDATE` the existing rows for the incoming fingerprints, so
   two imports of the same project cannot race.
2. `INSERT … ON CONFLICT (project_id, fingerprint) DO UPDATE` to refresh
   `last_seen_at`, severity and scan id.
3. A finding that was `fixed` and shows up again moves back to `triaged` and
   gets a `reopened` event.

The import result reports created, updated and reopened counts.

## Alternatives

- A CTE with `FOR UPDATE` feeding the upsert. My first version did this. In
  Postgres the CTE and the upsert see the same snapshot, so the "previous
  status" came back as null and every re-import counted as created. The
  integration test `re-import updates instead of duplicating` caught it, and
  splitting it into two statements fixed it.

## Consequences

- Re-imports are idempotent, which the tests check.
- The same CVE reported by two different tools (for example npm audit and
  Trivy both flagging `axios`) is still two findings, because `source` is part
  of the fingerprint. Correlating across tools by CVE or GHSA id is on the
  roadmap.
