import { RenderMode, type ServerRoute } from '@angular/ssr';

/**
 * Hybrid rendering. Public pages are rendered on the server: fast first paint
 * and crawlable. The weakness guide never changes between builds, so it is
 * rendered once, at build time. server.ts gives every response its own CSP nonce
 * either way. Everything under /app depends on the signed-in user and live data,
 * so it renders in the browser and SSR only ships the shell.
 */
export const serverRoutes: ServerRoute[] = [
  { path: '', renderMode: RenderMode.Server },
  { path: 'login', renderMode: RenderMode.Server },
  { path: 'weaknesses', renderMode: RenderMode.Prerender },
  { path: 'app/**', renderMode: RenderMode.Client },
  { path: '**', renderMode: RenderMode.Server, status: 404 },
];
