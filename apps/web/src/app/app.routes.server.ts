import { RenderMode, type ServerRoute } from '@angular/ssr';

/**
 * Hybrid rendering. Public pages are rendered on the server per request: fast
 * first paint, crawlable, and each response gets its own CSP nonce (a
 * prerendered file could not). Everything under /app depends on the signed-in
 * user and live data, so it renders in the browser and SSR only ships the shell.
 */
export const serverRoutes: ServerRoute[] = [
  { path: '', renderMode: RenderMode.Server },
  { path: 'login', renderMode: RenderMode.Server },
  { path: 'app/**', renderMode: RenderMode.Client },
  { path: '**', renderMode: RenderMode.Server, status: 404 },
];
