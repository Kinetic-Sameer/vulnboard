import type { NextFunction, Request, Response } from 'express';
import { HttpError } from '../utils/errors.js';

const SAFE_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);

/**
 * CSRF defence for cookie-authenticated requests. The session cookie is
 * SameSite=Strict, and on top of that every state-changing request must come
 * from an allowed Origin. Browsers always send Origin on cross-site POSTs, so a
 * forged form or fetch from another site is rejected here.
 */
export function checkOrigin(allowedOrigins: string[]) {
  const allowed = new Set(allowedOrigins);
  return (req: Request, _res: Response, next: NextFunction) => {
    if (SAFE_METHODS.has(req.method)) return next();
    const origin = requestOrigin(req);
    if (origin && allowed.has(origin)) return next();
    next(new HttpError(403, 'Request origin not allowed'));
  };
}

/**
 * Same-origin requests through the reverse proxy may omit Origin on some older
 * browsers, so fall back to Referer in that case.
 */
function requestOrigin(req: Request): string | null {
  return req.get('origin') || originOf(req.get('referer'));
}

function originOf(url: string | undefined): string | null {
  return url && URL.canParse(url) ? new URL(url).origin : null;
}
