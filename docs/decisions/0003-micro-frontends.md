# 0003: The risk summary is a React micro-frontend

Status: accepted

## Context

VulnBoard has to slot into a larger portal (Panelverse) that is not all
Angular. The overview panel, a severity breakdown with SLA status, is also
useful on its own in that portal. I wanted the boundary between host and remote
to be a small, typed contract rather than a shared framework version.

## Decision

`apps/risk-summary` is a React 19 app built by Vite in library mode into one
ES module. It exports:

```ts
export const mount: MountFn<RiskSummaryProps> = (element, props) => {
  // renders into a shadow root on `element`
  return { update(next) { … }, unmount() { … } };
};
```

The types live in `packages/contracts`, so host and remote are checked against
the same definitions at build time.

The Angular host reads `/remotes.json` at runtime, which maps a remote name to
a URL. `RemoteHost` imports that module, calls `mount` once, calls `update`
when its input signal changes, and `unmount` on destroy. Only same-origin URLs
are accepted, so a tampered manifest cannot pull script from another site, and
the CSP (`script-src 'self'`) would block it anyway.

## Alternatives

- Webpack Module Federation: what I used at work, but it ties the host to
  webpack, and Angular now builds with esbuild.
- Native Federation: shares dependencies between host and remote. Worth it when
  several remotes share React; with one remote the plain module is simpler.
- Web Components via Angular Elements: works the other way round (Angular
  inside something else). Useful later if Panelverse wants the board itself.

## Consequences

- The remote ships its own React (about 70 kB gzipped). Acceptable for one
  panel, not for ten.
- The remote can be deployed on its own: change the bundle, the manifest
  points at it, the host does not rebuild.
- Shadow DOM keeps the two apps' CSS apart in both directions.
