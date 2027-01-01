import type { Logger } from 'pino';
import type { Db, DbClient } from '../db/pool.js';
import type { IntelService } from '../intel/intel.service.js';
import { enrichDueFindings } from './enrichment.js';

// Any fixed number, different from the one the migrations use.
const ENRICHMENT_LOCK = 727002;

/**
 * Decides when findings are enriched. It runs apart from imports, so an import
 * never waits for an outside source or fails with it.
 */
export class EnricherService {
  private running: Promise<void> | null = null;
  private runAgain = false;
  private timer: NodeJS.Timeout | undefined;

  constructor(
    private readonly db: Db,
    private readonly intel: IntelService,
    private readonly logger: Logger,
  ) {}

  /** Runs now and then every `intervalMs`. A run with nothing due is one small query. */
  start(intervalMs: number): void {
    void this.run();
    this.timer = setInterval(() => void this.run(), intervalMs);
    this.timer.unref();
  }

  stop(): void {
    clearInterval(this.timer);
    this.runAgain = false;
  }

  /** Enriches every finding that is due. Never throws. A call during a run makes it go round once more. */
  run(): Promise<void> {
    if (this.running) {
      this.runAgain = true;
      return this.running;
    }
    this.running = this.runUntilDone().finally(() => (this.running = null));
    return this.running;
  }

  private async runUntilDone(): Promise<void> {
    do {
      this.runAgain = false;
      await this.runOnce().catch((err: unknown) => this.logger.error({ err }, 'Could not enrich findings'));
    } while (this.runAgain);
  }

  private async runOnce(): Promise<void> {
    const client = await this.db.connect();
    try {
      await this.enrichUnlessBusy(client);
    } finally {
      client.release();
    }
  }

  /** One API instance at a time. The others skip, because the work is already being done. */
  private async enrichUnlessBusy(client: DbClient): Promise<void> {
    const { rows } = await client.query<{ locked: boolean }>('SELECT pg_try_advisory_lock($1) AS locked', [
      ENRICHMENT_LOCK,
    ]);
    if (!rows[0]!.locked) return;
    try {
      const counts = await enrichDueFindings(client, this.intel);
      if (counts.due) this.logger.info(counts, 'Enriched findings');
    } finally {
      await client.query('SELECT pg_advisory_unlock($1)', [ENRICHMENT_LOCK]);
    }
  }
}
