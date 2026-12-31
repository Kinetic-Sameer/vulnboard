import type { Role, User } from '@vulnboard/contracts';
import type { Db } from '../db/pool.js';
import { hashPassword } from '../auth/passwords.js';

export async function findUserForLogin(db: Db, email: string) {
  const { rows } = await db.query<{ id: string; email: string; name: string; role: Role; password_hash: string }>(
    'SELECT id, email, name, role, password_hash FROM users WHERE email = $1',
    [email],
  );
  return rows[0] ?? null;
}

export async function getUser(db: Db, id: string): Promise<User | null> {
  const { rows } = await db.query<User>('SELECT id, email, name, role FROM users WHERE id = $1', [id]);
  return rows[0] ?? null;
}

export async function listUsers(db: Db): Promise<User[]> {
  return (await db.query<User>('SELECT id, email, name, role FROM users ORDER BY name')).rows;
}

export async function createUser(
  db: Db,
  user: { email: string; name: string; role: Role; password: string },
): Promise<User> {
  const { rows } = await db.query<User>(
    `INSERT INTO users (email, name, role, password_hash) VALUES ($1, $2, $3, $4)
     RETURNING id, email, name, role`,
    [user.email, user.name, user.role, await hashPassword(user.password)],
  );
  return rows[0]!;
}
