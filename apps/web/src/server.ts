import {
  AngularNodeAppEngine,
  createNodeRequestHandler,
  isMainModule,
  writeResponseToNodeResponse,
} from '@angular/ssr/node';
import express from 'express';
import { randomBytes } from 'node:crypto';
import { join } from 'node:path';

const browserDistFolder = join(import.meta.dirname, '../browser');
const NONCE_PLACEHOLDER = '__CSP_NONCE__';

const app = express();
const angularApp = new AngularNodeAppEngine();
app.disable('x-powered-by');

/**
 * Strict CSP with a fresh nonce per response. index.html carries
 * ngCspNonce="__CSP_NONCE__", so Angular stamps that value on every inline
 * <style> and on the hydration bootstrap <script>. We swap in a real random
 * nonce here, which means no 'unsafe-inline' for scripts or styles.
 */
function contentSecurityPolicy(nonce: string): string {
  return [
    "default-src 'self'",
    `script-src 'self' 'nonce-${nonce}'`,
    `style-src 'self' 'nonce-${nonce}'`,
    "img-src 'self' data:",
    "font-src 'self'",
    "connect-src 'self'",
    "object-src 'none'",
    "base-uri 'self'",
    "form-action 'self'",
    "frame-ancestors 'none'",
  ].join('; ');
}

async function sendHtmlWithNonce(page: Response, res: express.Response): Promise<void> {
  const nonce = randomBytes(16).toString('base64');
  const html = (await page.text()).replaceAll(NONCE_PLACEHOLDER, nonce);
  page.headers.forEach((value, name) => {
    // The length changes with the nonce, so Express works it out again.
    if (name !== 'content-length') res.setHeader(name, value);
  });
  res.setHeader('Content-Security-Policy', contentSecurityPolicy(nonce));
  res.setHeader('Cache-Control', 'no-store');
  res.status(page.status).send(html);
}

const serveFile = express.static(browserDistFolder, {
  maxAge: '1y',
  index: false,
  redirect: false,
  setHeaders: (res, path) => {
    // Hashed bundles can be cached for a year; the manifest must not be.
    if (path.endsWith('remotes.json')) res.setHeader('Cache-Control', 'no-cache');
  },
});

app.use((req, res, next) => {
  // Prerendered pages are files too, but must go through Angular below to get their nonce and policy.
  if (req.path.endsWith('.html')) return next();
  serveFile(req, res, next);
});

app.use(async (req, res, next) => {
  try {
    const response = await angularApp.handle(req);
    if (!response) return next();

    const isHtml = response.headers.get('content-type')?.includes('text/html');
    if (isHtml) await sendHtmlWithNonce(response, res);
    else await writeResponseToNodeResponse(response, res);
  } catch (err) {
    next(err);
  }
});

if (isMainModule(import.meta.url) || process.env['pm_id']) {
  const port = process.env['PORT'] || 4000;
  app.listen(port, (error) => {
    if (error) throw error;
    console.log(`SSR server listening on http://localhost:${port}`);
  });
}

/** Used by the Angular CLI dev server and at build time. */
export const reqHandler = createNodeRequestHandler(app);
