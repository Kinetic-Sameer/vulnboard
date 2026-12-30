import type { z } from 'zod';
import { RateLimiter, sleep, type Sleep } from './rate-limiter.js';

export type FetchLike = typeof fetch;

/** An outside source could not give a usable answer. */
export class SourceError extends Error {
  constructor(
    readonly source: string,
    message: string,
    readonly status?: number,
  ) {
    super(`${source}: ${message}`);
  }
}

export interface SourceOptions {
  name: string;
  /** Fixed in code. Callers only choose the path and query under it. */
  baseUrl: string;
  limit: { max: number; windowMs: number };
  headers?: Record<string, string>;
  /** Time for one attempt. */
  timeoutMs?: number;
  /** Time for the whole call: waiting for a slot, every attempt and the delays between them. */
  budgetMs?: number;
  retries?: number;
  maxBytes?: number;
}

export interface ClientDeps {
  fetch: FetchLike;
  sleep?: Sleep;
  now?: () => number;
}

interface RequestOptions {
  query?: Record<string, string>;
  body?: unknown;
}

const FIRST_DELAY_MS = 500;
/** After a source fails, leave it alone for a while so pages answer from the cache at once. */
const PAUSE_MS = 30_000;
const MAX_PAUSE_MS = 3_600_000;

const isTemporary = (status: number) => status === 429 || status >= 500;

/** Calls one outside JSON API with a rate limit, timeouts, retries and a checked response. */
export class SourceClient {
  private readonly limiter: RateLimiter;
  private readonly wait: Sleep;
  private readonly now: () => number;
  private pausedUntil = 0;

  constructor(
    private readonly options: SourceOptions,
    private readonly deps: ClientDeps,
  ) {
    this.wait = deps.sleep ?? sleep;
    this.now = deps.now ?? Date.now;
    this.limiter = new RateLimiter(options.limit.max, options.limit.windowMs, this.wait, this.now);
  }

  async request<T extends z.ZodType>(path: string, schema: T, request: RequestOptions = {}): Promise<z.infer<T>> {
    const { name, retries = 2, budgetMs = 20_000 } = this.options;
    if (this.now() < this.pausedUntil) throw new SourceError(name, 'paused after a recent failure');

    const deadline = this.now() + budgetMs;
    for (let attempt = 0; ; attempt++) {
      if (!(await this.limiter.take(deadline))) throw new SourceError(name, 'over our own rate limit');

      let failure: SourceError;
      let retryAfterMs = 0;
      try {
        const res = await this.send(path, request, deadline);
        if (res.ok) return this.check(schema, await this.readJson(res));
        await res.body?.cancel();
        failure = new SourceError(name, `answered ${res.status}`, res.status);
        // The source is up and has refused this request, so asking again will not help.
        if (!isTemporary(res.status)) throw failure;
        retryAfterMs = (Number(res.headers.get('retry-after')) || 0) * 1000;
      } catch (err) {
        if (err instanceof SourceError) {
          // A page that is not what we expect will not fix itself in a second.
          if (err.status === undefined) this.pause();
          throw err;
        }
        failure = new SourceError(name, err instanceof Error ? `${err.name}: ${err.message}` : 'request failed');
      }

      const delay = Math.max(FIRST_DELAY_MS * 3 ** attempt, retryAfterMs);
      if (attempt >= retries || this.now() + delay >= deadline) {
        this.pause(retryAfterMs);
        throw failure;
      }
      await this.wait(delay);
    }
  }

  private pause(atLeastMs = 0): void {
    this.pausedUntil = this.now() + Math.min(Math.max(PAUSE_MS, atLeastMs), MAX_PAUSE_MS);
  }

  private send(path: string, { query, body }: RequestOptions, deadline: number): Promise<Response> {
    const url = new URL(this.options.baseUrl + path);
    for (const [key, value] of Object.entries(query ?? {})) url.searchParams.set(key, value);
    const timeout = Math.max(1, Math.min(this.options.timeoutMs ?? 10_000, deadline - this.now()));
    return this.deps.fetch(url, {
      method: body === undefined ? 'GET' : 'POST',
      headers: {
        accept: 'application/json',
        'user-agent': 'VulnBoard',
        ...(body === undefined ? {} : { 'content-type': 'application/json' }),
        ...this.options.headers,
      },
      body: body === undefined ? undefined : JSON.stringify(body),
      // A redirect could lead to a host we did not choose, taking our key with it.
      redirect: 'error',
      signal: AbortSignal.timeout(timeout),
    });
  }

  private async readJson(res: Response): Promise<unknown> {
    const { name, maxBytes = 5_000_000 } = this.options;
    const chunks: Uint8Array[] = [];
    let size = 0;
    for await (const chunk of res.body ?? []) {
      size += chunk.byteLength;
      if (size > maxBytes) throw new SourceError(name, `answer is larger than ${maxBytes} bytes`);
      chunks.push(chunk);
    }
    try {
      return JSON.parse(Buffer.concat(chunks).toString('utf8'));
    } catch {
      throw new SourceError(name, 'answer is not JSON');
    }
  }

  private check<T extends z.ZodType>(schema: T, json: unknown): z.infer<T> {
    const parsed = schema.safeParse(json);
    if (parsed.success) return parsed.data;
    const issue = parsed.error.issues[0];
    throw new SourceError(this.options.name, `unexpected answer at ${issue?.path.join('.')}: ${issue?.message}`);
  }
}
