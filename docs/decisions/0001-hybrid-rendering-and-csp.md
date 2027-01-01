# 0001: Hybrid rendering, and a CSP nonce per response

Status: accepted

## Context

The landing page and the login page are public and should load fast and be
readable without JavaScript. Everything under `/app` sits behind a session and
is a dashboard: server rendering it buys little and means the SSR server has to
forward cookies to the API.

I also wanted a strict Content Security Policy with no `'unsafe-inline'`.
Angular's hydration writes inline `<script>` tags for transfer state and event
replay, so a static policy either blocks them or has to be loosened.

## Decision

- `app.routes.server.ts` renders `''` and `login` on the server, and
  `app/**` on the client. Unknown paths render a server-side 404 with a real
  404 status.
- The weakness guide is prerendered, because it only changes with a new build. Its
  file holds the nonce placeholder, and `server.ts` swaps it like on any other page.
  Requests for `.html` files always go that way, and are never served as plain files.
- `index.html` sets `ngCspNonce="__CSP_NONCE__"` on the root element.
  `server.ts` generates 16 random bytes per request, swaps the placeholder in
  the rendered HTML and sends the same value in the `Content-Security-Policy`
  header: `script-src 'self' 'nonce-…'`, `style-src 'self' 'nonce-…'`.
- The React remote attaches its styles with constructable stylesheets
  (`adoptedStyleSheets`) inside a shadow root, so it needs no inline `<style>`.

## Consequences

- No `'unsafe-inline'` anywhere. Checked in the browser: every inline script
  carries the nonce, and the console is clean apart from the expected 401 from
  `/api/auth/me` before sign-in.
- Pages cannot be cached by a browser or CDN, because each response has its own
  nonce. Fine at this size; a CDN would need edge-side nonce injection.
- The API has its own, tighter policy (`default-src 'none'`) because it only
  returns JSON.
