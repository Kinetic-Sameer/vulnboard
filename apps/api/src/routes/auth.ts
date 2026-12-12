import { Router } from 'express';
import rateLimit, { ipKeyGenerator } from 'express-rate-limit';
import { z } from 'zod';
import type { Db } from '../db/pool.js';
import { dummyPasswordHash, verifyPassword } from '../auth/passwords.js';
import { SESSION_COOKIE } from '../auth/middleware.js';
import type { TokenService } from '../auth/tokens.js';
import { HttpError, unauthorised } from '../lib/errors.js';
import { parse } from '../lib/validate.js';
import { findUserForLogin, getUser } from '../services/users.js';

const loginBody = z.object({
  email: z.string().trim().toLowerCase().email().max(254),
  password: z.string().min(1).max(200),
});

export function authRoutes(db: Db, tokens: TokenService, secureCookies: boolean) {
  const router = Router();

  // 10 attempts per 15 minutes per IP and email pair, to slow down guessing
  // without letting one attacker lock everyone out of a shared office IP.
  const loginLimiter = rateLimit({
    windowMs: 15 * 60_000,
    limit: 10,
    standardHeaders: 'draft-8',
    legacyHeaders: false,
    keyGenerator: (req) => `${ipKeyGenerator(req.ip ?? '')}:${String(req.body?.email ?? '').toLowerCase()}`,
    handler: (_req, _res, next) => next(new HttpError(429, 'Too many sign-in attempts. Try again in 15 minutes.')),
  });

  router.post('/login', loginLimiter, async (req, res) => {
    const { email, password } = parse(loginBody, req.body);
    const user = await findUserForLogin(db, email);
    const ok = await verifyPassword(user?.password_hash ?? (await dummyPasswordHash()), password);
    if (!user || !ok) throw new HttpError(401, 'Email or password is incorrect');

    const token = await tokens.sign({ sub: user.id, role: user.role, name: user.name });
    res.cookie(SESSION_COOKIE, token, {
      httpOnly: true,
      secure: secureCookies,
      sameSite: 'strict',
      path: '/api',
      maxAge: tokens.maxAgeMs,
    });
    res.json({ id: user.id, email: user.email, name: user.name, role: user.role });
  });

  router.post('/logout', (_req, res) => {
    res.clearCookie(SESSION_COOKIE, { path: '/api', sameSite: 'strict', secure: secureCookies, httpOnly: true });
    res.status(204).end();
  });

  router.get('/me', async (req, res) => {
    if (!req.user) throw unauthorised();
    // Read from the database so a deleted or re-roled user is noticed straight away.
    const user = await getUser(db, req.user.sub);
    if (!user) throw unauthorised();
    res.json(user);
  });

  return router;
}
