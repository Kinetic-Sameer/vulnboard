import type { Request } from 'express';
import { ipKeyGenerator, rateLimit } from 'express-rate-limit';
import { HttpError } from '../utils/errors.js';

const MINUTE_MS = 60_000;

interface LimitOptions {
  windowMs: number;
  limit: number;
  keyGenerator: (req: Request) => string;
  message: string;
}

function limitRequests({ message, ...options }: LimitOptions) {
  return rateLimit({
    ...options,
    standardHeaders: 'draft-8',
    legacyHeaders: false,
    handler: (_req, _res, next) => next(new HttpError(429, message)),
  });
}

/** A ceiling for everything, far above what one person's browser needs. */
export const limitApiCalls = () =>
  limitRequests({
    windowMs: MINUTE_MS,
    limit: 600,
    keyGenerator: (req) => ipKeyGenerator(req.ip ?? ''),
    message: 'Too many requests. Try again in a minute.',
  });

/**
 * 10 attempts per 15 minutes per IP and email pair, to slow down guessing
 * without letting one attacker lock everyone out of a shared office IP.
 */
export const limitLogins = () =>
  limitRequests({
    windowMs: 15 * MINUTE_MS,
    limit: 10,
    keyGenerator: (req) => `${ipKeyGenerator(req.ip ?? '')}:${String(req.body?.email ?? '').toLowerCase()}`,
    message: 'Too many sign-in attempts. Try again in 15 minutes.',
  });

/** Checking the current password is another way to guess it. */
export const limitPasswordChanges = () =>
  limitRequests({
    windowMs: 15 * MINUTE_MS,
    limit: 10,
    keyGenerator: (req) => req.user!.sub,
    message: 'Too many attempts to change your password. Try again in 15 minutes.',
  });

/** Every new CVE search spends some of the server's small NVD allowance. */
export const limitSearches = () =>
  limitRequests({
    windowMs: MINUTE_MS,
    limit: 30,
    keyGenerator: (req) => req.user!.sub,
    message: 'Too many searches. Try again in a minute.',
  });
