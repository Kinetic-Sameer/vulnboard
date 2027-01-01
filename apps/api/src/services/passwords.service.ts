import { hashPassword, verifyPassword } from '../auth/passwords.js';
import type { PwnedPasswords } from '../auth/pwned-passwords.js';
import type { Db } from '../db/pool.js';
import { HttpError, unauthorised } from '../utils/errors.js';

export interface PasswordChange {
  userId: string;
  currentPassword: string;
  newPassword: string;
}

export async function changePassword(db: Db, pwnedPasswords: PwnedPasswords, change: PasswordChange): Promise<void> {
  const { userId, currentPassword, newPassword } = change;
  const currentHash = await readPasswordHash(db, userId);
  if (!(await verifyPassword(currentHash, currentPassword))) {
    throw new HttpError(422, 'Your current password is incorrect.');
  }
  if (newPassword === currentPassword) {
    throw new HttpError(422, 'Choose a password that is different from your current one.');
  }
  await pwnedPasswords.refuseBreached(newPassword);
  await db.query('UPDATE users SET password_hash = $2 WHERE id = $1', [userId, await hashPassword(newPassword)]);
}

async function readPasswordHash(db: Db, userId: string): Promise<string> {
  const { rows } = await db.query<{ password_hash: string }>('SELECT password_hash FROM users WHERE id = $1', [userId]);
  // The session outlived the account.
  if (!rows[0]) throw unauthorised();
  return rows[0].password_hash;
}
