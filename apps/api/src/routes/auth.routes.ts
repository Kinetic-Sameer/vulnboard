import { Router, type CookieOptions } from 'express';
import { z } from 'zod';
import { PASSWORD_MIN_LENGTH, type AccountOptions } from '@vulnboard/contracts';
import type { Config } from '../config.js';
import type { Db } from '../db/pool.js';
import { dummyPasswordHash, verifyPassword } from '../auth/passwords.js';
import type { PwnedPasswords } from '../auth/pwned-passwords.js';
import { requireRole, SESSION_COOKIE } from '../middleware/session.js';
import { limitLogins, limitPasswordChanges } from '../middleware/rate-limits.js';
import type { TokenService } from '../auth/tokens.js';
import { HttpError, unauthorised } from '../utils/errors.js';
import { parse } from '../utils/validate.js';
import { changePassword } from '../services/passwords.service.js';
import { findUserForLogin, getUser } from '../services/users.service.js';

const MAX_PASSWORD_LENGTH = 200;

const loginBody = z.object({
  email: z.string().trim().toLowerCase().email().max(254),
  password: z.string().min(1).max(MAX_PASSWORD_LENGTH),
});

const passwordBody = z.object({
  currentPassword: z.string().min(1).max(MAX_PASSWORD_LENGTH),
  newPassword: z
    .string()
    .min(PASSWORD_MIN_LENGTH, `Use at least ${PASSWORD_MIN_LENGTH} characters.`)
    .max(MAX_PASSWORD_LENGTH),
});

export function authRoutes(db: Db, tokens: TokenService, config: Config, pwnedPasswords: PwnedPasswords) {
  const router = Router();
  const canChangePassword = !config.DEMO_MODE;
  const cookie: CookieOptions = {
    httpOnly: true,
    secure: config.NODE_ENV === 'production',
    sameSite: 'strict',
    path: '/api',
  };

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

  router.get('/options', requireRole('viewer'), (_req, res) => {
    res.json({ canChangePassword } satisfies AccountOptions);
  });

  router.post('/password', requireRole('viewer'), limitPasswordChanges(), async (req, res) => {
    if (!canChangePassword) throw new HttpError(403, 'Passwords cannot be changed in the public demo.');
    await changePassword(db, pwnedPasswords, { userId: req.user!.sub, ...parse(passwordBody, req.body) });
    res.status(204).end();
  });

  return router;
}
