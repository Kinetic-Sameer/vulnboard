import type { Db } from '../db/pool.js';

export interface CacheEntry<T> {
  value: T;
  fetchedAt: string;
}

/** Answers from outside sources, kept in Postgres so they survive a restart or an outage. */
export class IntelCache {
  constructor(private readonly db: Db) {}

  async get<T>(source: string, key: string): Promise<CacheEntry<T> | null> {
    return (await this.getMany<T>(source, [key])).get(key) ?? null;
  }

  async getMany<T>(source: string, keys: string[]): Promise<Map<string, CacheEntry<T>>> {
    const { rows } = await this.db.query<{ key: string; payload: { value: T }; fetched_at: string }>(
      'SELECT key, payload, fetched_at FROM intel_cache WHERE source = $1 AND key = ANY($2::text[])',
      [source, keys],
    );
    return new Map(rows.map((row) => [row.key, { value: row.payload.value, fetchedAt: row.fetched_at }]));
  }

  async put(source: string, values: Map<string, unknown>): Promise<void> {
    // Wrapped in an object so that "we asked, and there is nothing" can be stored too.
    const payloads = [...values.values()].map((value) => JSON.stringify({ value }));
    await this.db.query(
      `INSERT INTO intel_cache (source, key, payload)
       SELECT $1, k, p::jsonb FROM unnest($2::text[], $3::text[]) AS t (k, p)
       ON CONFLICT (source, key) DO UPDATE SET payload = EXCLUDED.payload, fetched_at = now()`,
      [source, [...values.keys()], payloads],
    );
  }

  /** Old searches and scores nobody has asked about for a month. */
  async prune(): Promise<void> {
    await this.db.query("DELETE FROM intel_cache WHERE fetched_at < now() - interval '30 days'");
  }
}
