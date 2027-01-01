# Threat intelligence fixtures

Recorded from the real sources on 30 December 2026 by
`npm run fixtures:intel -w apps/api`. Unused entries and fields are cut; the
rest is as received.

One file is not a recording: `github-advisory.example.json` is the example
answer in GitHub's own
[OpenAPI description](https://github.com/github/rest-api-description).

`osv-samples.json` and `epss-samples.json` were recorded on 31 December 2026.
They hold the answers for the findings in `samples/`.

`osv-lockfile.json` was recorded on 1 January 2027. It holds OSV's answers for
every public package in `samples/package-lock.sample.json`, keyed by package.

`pwned-range.json` was recorded on 1 January 2027: part of the Pwned Passwords
answer for "password1234", with a few of its padding lines.
