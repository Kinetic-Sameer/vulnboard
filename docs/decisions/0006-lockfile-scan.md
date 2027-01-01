# 0006: A lockfile is checked against OSV during the import

Status: accepted

## Context

The other imports need a scanner to have run first. A `package-lock.json` is already
in every npm project, and lists the exact version of everything installed. OSV can
say which of those versions have known vulnerabilities.

So this import has to ask an outside source before it has any findings.

## Decision

`importLockfile` in the API reads the lockfile, asks OSV about its packages in
batches of up to 1,000, loads each advisory, and then saves the findings in the
same way as every other report (ADR 0002).

- **It waits for OSV.** The findings are the whole point of the import, unlike the
  badges in ADR 0005.
- **All or nothing.** If OSV fails at any step, the import is refused with a message
  and nothing is saved. Half an answer would look like a clean project. Advisories
  that did load are cached, so trying again is quicker.
- **Only public packages are sent.** A package is checked when the lockfile says it
  came from `registry.npmjs.org`. Names from a private registry, a git repository or
  a local file can give away what a company is building, so they stay here. The
  result says how many packages were checked and how many were not.

## Details worth knowing

- **Each installed version is its own finding**, such as `qs@6.11.0`, because each
  one can need a different fix.
- **The fix is the nearest fixed version above the installed one.** Advisories often
  list one for each major version.
- **Severity comes from the advisory.** OSV gives the CVSS vector and not the score,
  so these findings have no score. Reports of malicious packages have no severity
  and count as critical.
- **Withdrawn advisories are skipped.**
- **`semver` is a new dependency**, to compare versions the way npm does, including
  pre-releases. It is npm's own library and has no dependencies.

## Alternatives

- Send every package. Simpler, but it would leak private names.
- Import first and look for vulnerabilities later. The import would say "0 findings",
  which is exactly what a safe project looks like.
- Run `npm audit` on the server. It would need npm in the API image, and would run it
  on a file that a user uploaded.

## Consequences

- A private package published on npmjs.com itself cannot be told apart from a public
  one, so its name is sent.
- Bundled packages have no source in the lockfile. They are counted as not checked.
- A lockfile with more than about 300 advisories can go over our own limit for OSV.
  The import is then refused, and works when tried again a minute later.
- Importing `npm audit` output for the same project gives the same issues a second
  time, because each tool keeps its own findings. Use one or the other.
