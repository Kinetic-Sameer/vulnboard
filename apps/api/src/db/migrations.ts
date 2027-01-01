import { readdir, readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import type { Db, DbClient } from './pool.js';

const DEFAULT_DIR = fileURLToPath(new URL('../../../../db/migrations', import.meta.url));

const MIGRATION_LOCK = 727001;

/**
 * Applies any .sql files in the migrations folder that have not run yet,
 * in file-name order, each in its own transaction. An advisory lock stops two
 * API instances migrating at the same time.
 */
export async function runMigrations(db: Db, dir = process.env.MIGRATIONS_DIR ?? DEFAULT_DIR): Promise<string[]> {
  const client = await db.connect();
  try {
    await client.query('SELECT pg_advisory_lock($1)', [MIGRATION_LOCK]);
    const pending = await findPending(client, dir);
    for (const file of pending) await applyMigration(client, dir, file);
    return pending;
  } finally {
    await client.query('SELECT pg_advisory_unlock($1)', [MIGRATION_LOCK]).catch(() => undefined);
    client.release();
  }
}

async function findPending(client: DbClient, dir: string): Promise<string[]> {
  await client.query(`
    CREATE TABLE IF NOT EXISTS schema_migrations (
      name text PRIMARY KEY,
      applied_at timestamptz NOT NULL DEFAULT now()
    )`);
  const { rows } = await client.query<{ name: string }>('SELECT name FROM schema_migrations');
  const applied = new Set(rows.map((row) => row.name));
  const files = await readdir(dir);
  return files.filter((file) => file.endsWith('.sql') && !applied.has(file)).sort();
}

async function applyMigration(client: DbClient, dir: string, file: string): Promise<void> {
  const sql = await readFile(path.join(dir, file), 'utf8');
  await client.query('BEGIN');
  try {
    await client.query(sql);
    await client.query('INSERT INTO schema_migrations (name) VALUES ($1)', [file]);
    await client.query('COMMIT');
  } catch (error) {
    await client.query('ROLLBACK');
    throw new Error(`Migration ${file} failed: ${(error as Error).message}`);
  }
}
