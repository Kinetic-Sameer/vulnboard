import type { NextFunction, Request, Response } from 'express';
import { hasRole, type Role } from '@vulnboard/contracts';
import type { SessionClaims, TokenService } from '../auth/tokens.js';
import { forbidden, unauthorised } from '../utils/errors.js';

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
    // A missing cookie is checked like any other bad token, and fails.
    const claims = await tokens.verify(String(req.cookies?.[SESSION_COOKIE] ?? ''));
    if (claims) req.user = claims;
    next();
  };
}

/** Requires a signed-in user with at least the given role. */
export function requireRole(minimum: Role) {
  return (req: Request, _res: Response, next: NextFunction) => {
    if (!req.user) return next(unauthorised());
    if (!hasRole(req.user.role, minimum)) return next(forbidden());
    next();
  };
}
