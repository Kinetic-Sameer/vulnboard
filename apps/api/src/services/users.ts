import type { Project, Role, User } from '@vulnboard/contracts';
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
  u: { email: string; name: string; role: Role; password: string },
): Promise<User> {
  const { rows } = await db.query<User>(
    `INSERT INTO users (email, name, role, password_hash) VALUES ($1, $2, $3, $4)
     RETURNING id, email, name, role`,
    [u.email, u.name, u.role, await hashPassword(u.password)],
  );
  return rows[0]!;
}

export async function listProjects(db: Db): Promise<Project[]> {
  const { rows } = await db.query<Project>(
    `SELECT p.id, p.name, p.repo_url AS "repoUrl",
            count(f.id) FILTER (WHERE f.status IN ('new', 'triaged', 'in_progress'))::int AS "openCount"
       FROM projects p
       LEFT JOIN findings f ON f.project_id = p.id
      GROUP BY p.id
      ORDER BY p.name`,
  );
  return rows;
}

export async function createProject(db: Db, p: { name: string; repoUrl: string | null }): Promise<Project> {
  const { rows } = await db.query<Project>(
    `INSERT INTO projects (name, repo_url) VALUES ($1, $2)
     RETURNING id, name, repo_url AS "repoUrl", 0 AS "openCount"`,
    [p.name, p.repoUrl],
  );
  return rows[0]!;
}
