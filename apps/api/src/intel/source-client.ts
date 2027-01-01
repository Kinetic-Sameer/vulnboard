import type { z } from 'zod';
import { RateLimiter, sleep, type Sleep } from '../utils/rate-limiter.js';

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
  /** What the source answers with. */
  format?: 'json' | 'text';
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

const DEFAULT_OPTIONS = {
  headers: {},
  timeoutMs: 10_000,
  budgetMs: 20_000,
  retries: 2,
  maxBytes: 5_000_000,
  format: 'json' as const,
};
const COMMON_HEADERS = { 'user-agent': 'VulnBoard' };
const ACCEPT = { json: 'application/json', text: 'text/plain' };
const JSON_CONTENT = { 'content-type': 'application/json' };

/** A failure that may go away if we wait. */
interface TemporaryFailure {
  failure: SourceError;
  retryAfterMs: number;
}

const isTemporary = (status: number) => status === 429 || status >= 500;

/** Calls one outside API with a rate limit, timeouts, retries and a checked response. */
export class SourceClient {
  private readonly limiter: RateLimiter;
  private readonly wait: Sleep;
  private readonly now: () => number;
  private readonly options: Required<SourceOptions>;
  private pausedUntil = 0;

  constructor(
    options: SourceOptions,
    private readonly deps: ClientDeps,
  ) {
    this.options = { ...DEFAULT_OPTIONS, ...options };
    this.wait = deps.sleep ?? sleep;
    this.now = deps.now ?? Date.now;
    this.limiter = new RateLimiter(options.limit.max, options.limit.windowMs, this.wait, this.now);
  }

  async request<T extends z.ZodType>(path: string, schema: T, request: RequestOptions = {}): Promise<z.infer<T>> {
    if (this.now() < this.pausedUntil) throw this.failure('paused after a recent failure');

    const deadline = this.now() + this.options.budgetMs;
    for (let attempt = 0; ; attempt++) {
      if (!(await this.limiter.take(deadline))) throw this.failure('over our own rate limit');

      const outcome = await this.tryOnce(path, schema, request, deadline);
      if ('value' in outcome) return outcome.value;

      await this.waitToRetry(outcome, attempt, deadline);
    }
  }

  /** Waits longer after each attempt. Gives up, and throws, when out of retries or time. */
  private async waitToRetry(
    { failure, retryAfterMs }: TemporaryFailure,
    attempt: number,
    deadline: number,
  ): Promise<void> {
    const delay = Math.max(FIRST_DELAY_MS * 3 ** attempt, retryAfterMs);
    if (attempt >= this.options.retries || this.now() + delay >= deadline) {
      this.pause(retryAfterMs);
      throw failure;
    }
    await this.wait(delay);
  }

  /** Returns the answer or a failure worth retrying. Throws when asking again would not help. */
  private async tryOnce<T extends z.ZodType>(
    path: string,
    schema: T,
    request: RequestOptions,
    deadline: number,
  ): Promise<{ value: z.infer<T> } | TemporaryFailure> {
    try {
      const res = await this.send(path, request, deadline);
      if (!res.ok) return await this.explainRefusal(res);
      return { value: this.check(schema, await this.readBody(res)) };
    } catch (error) {
      if (!(error instanceof SourceError)) return { failure: this.connectionFailure(error), retryAfterMs: 0 };
      // A page that is not what we expect will not fix itself in a second.
      if (error.status === undefined) this.pause();
      throw error;
    }
  }

  private async explainRefusal(res: Response): Promise<TemporaryFailure> {
    await res.body?.cancel();
    const failure = this.failure(`answered ${res.status}`, res.status);
    // The source is up and has refused this request, so asking again will not help.
    if (!isTemporary(res.status)) throw failure;
    return { failure, retryAfterMs: (Number(res.headers.get('retry-after')) || 0) * 1000 };
  }

  private connectionFailure(error: unknown): SourceError {
    const reason = error instanceof Error ? `${error.name}: ${error.message}` : 'request failed';
    return this.failure(reason);
  }

  private failure(message: string, status?: number): SourceError {
    return new SourceError(this.options.name, message, status);
  }

  private pause(atLeastMs = 0): void {
    this.pausedUntil = this.now() + Math.min(Math.max(PAUSE_MS, atLeastMs), MAX_PAUSE_MS);
  }

  private send(path: string, { query = {}, body }: RequestOptions, deadline: number): Promise<Response> {
    const { baseUrl, headers, timeoutMs, format } = this.options;
    const url = new URL(baseUrl + path);
    for (const [key, value] of Object.entries(query)) url.searchParams.set(key, value);
    const timeout = Math.max(1, Math.min(timeoutMs, deadline - this.now()));
    return this.deps.fetch(url, {
      method: body === undefined ? 'GET' : 'POST',
      body: JSON.stringify(body),
      // A redirect could lead to a host we did not choose, taking our key with it.
      redirect: 'error',
      signal: AbortSignal.timeout(timeout),
      headers: { ...COMMON_HEADERS, accept: ACCEPT[format], ...(body === undefined ? {} : JSON_CONTENT), ...headers },
    });
  }

  private async readBody(res: Response): Promise<unknown> {
    const text = await this.readText(res);
    if (this.options.format === 'text') return text;
    try {
      return JSON.parse(text);
    } catch {
      throw this.failure('answer is not JSON');
    }
  }

  private async readText(res: Response): Promise<string> {
    const { maxBytes } = this.options;
    const chunks: Uint8Array[] = [];
    let size = 0;
    for await (const chunk of res.body ?? []) {
      size += chunk.byteLength;
      if (size > maxBytes) throw this.failure(`answer is larger than ${maxBytes} bytes`);
      chunks.push(chunk);
    }
    return Buffer.concat(chunks).toString('utf8');
  }

  private check<T extends z.ZodType>(schema: T, answer: unknown): z.infer<T> {
    const parsed = schema.safeParse(answer);
    if (parsed.success) return parsed.data;
    const issue = parsed.error.issues[0];
    throw this.failure(`unexpected answer at ${issue?.path.join('.')}: ${issue?.message}`);
  }
}
