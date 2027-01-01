import { Router, type CookieOptions } from 'express';
import { z } from 'zod';
import type { Db } from '../db/pool.js';
import { dummyPasswordHash, verifyPassword } from '../auth/passwords.js';
import { SESSION_COOKIE } from '../middleware/session.js';
import { limitLogins } from '../middleware/rate-limits.js';
import type { TokenService } from '../auth/tokens.js';
import { HttpError, unauthorised } from '../utils/errors.js';
import { parse } from '../utils/validate.js';
import { findUserForLogin, getUser } from '../services/users.service.js';

const loginBody = z.object({
  email: z.string().trim().toLowerCase().email().max(254),
  password: z.string().min(1).max(200),
});

export function authRoutes(db: Db, tokens: TokenService, secureCookies: boolean) {
  const router = Router();
  const cookie: CookieOptions = { httpOnly: true, secure: secureCookies, sameSite: 'strict', path: '/api' };

  router.post('/login', limitLogins(), async (req, res) => {
    const { email, password } = parse(loginBody, req.body);
    const user = await findUserForLogin(db, email);
    const passwordMatches = await verifyPassword(user?.password_hash ?? (await dummyPasswordHash()), password);
    if (!user || !passwordMatches) throw new HttpError(401, 'Email or password is incorrect');

    const token = await tokens.sign({ sub: user.id, role: user.role, name: user.name });
    res.cookie(SESSION_COOKIE, token, { ...cookie, maxAge: tokens.maxAgeMs });
    res.json({ id: user.id, email: user.email, name: user.name, role: user.role });
  });

  router.post('/logout', (_req, res) => {
    res.clearCookie(SESSION_COOKIE, cookie);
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
