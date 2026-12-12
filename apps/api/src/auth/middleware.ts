import type { NextFunction, Request, Response } from 'express';
import type { Role } from '@vulnboard/contracts';
import { forbidden, unauthorised, HttpError } from '../lib/errors.js';
import type { SessionClaims, TokenService } from './tokens.js';

export const SESSION_COOKIE = 'vb_session';

declare global {
  // eslint-disable-next-line @typescript-eslint/no-namespace
  namespace Express {
    interface Request {
      user?: SessionClaims;
    }
  }
}

/** Reads the session cookie, if any, and attaches the user to the request. */
export function readSession(tokens: TokenService) {
  return async (req: Request, _res: Response, next: NextFunction) => {
    const token = req.cookies?.[SESSION_COOKIE] as string | undefined;
    if (token) {
      const claims = await tokens.verify(token);
      if (claims) req.user = claims;
    }
    next();
  };
}

const RANK: Record<Role, number> = { viewer: 0, triager: 1, admin: 2 };

/** Requires a signed-in user with at least the given role. */
export function requireRole(minimum: Role) {
  return (req: Request, _res: Response, next: NextFunction) => {
    if (!req.user) return next(unauthorised());
    if (RANK[req.user.role] < RANK[minimum]) return next(forbidden());
    next();
  };
}

const SAFE_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);

/**
 * CSRF defence for cookie-authenticated requests. The session cookie is
 * SameSite=Strict, and on top of that every state-changing request must come
 * from an allowed Origin. Browsers always send Origin on cross-site POSTs, so a
 * forged form or fetch from another site is rejected here.
 */
export function checkOrigin(allowed: string[]) {
  const allowedSet = new Set(allowed);
  return (req: Request, _res: Response, next: NextFunction) => {
    if (SAFE_METHODS.has(req.method)) return next();
    const origin = req.get('origin');
    if (origin && allowedSet.has(origin)) return next();
    // Same-origin requests through the reverse proxy may omit Origin on some
    // older browsers; fall back to Referer in that case.
    const referer = req.get('referer');
    if (!origin && referer) {
      try {
        if (allowedSet.has(new URL(referer).origin)) return next();
      } catch {
        /* fall through */
      }
    }
    next(new HttpError(403, 'Request origin not allowed'));
  };
}
