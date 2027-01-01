export type Sleep = (ms: number) => Promise<void>;
export const sleep: Sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

/**
 * Allows `max` calls in any `windowMs`. Callers over the limit wait for a slot,
 * unless that would take them past their deadline.
 */
export class RateLimiter {
  private readonly calls: number[] = [];

  constructor(
    private readonly max: number,
    private readonly windowMs: number,
    private readonly wait: Sleep = sleep,
    private readonly now: () => number = Date.now,
  ) {}

  /** Returns false when no slot is free before the deadline. */
  async take(deadline: number): Promise<boolean> {
    for (;;) {
      const now = this.now();
      this.forgetCallsBefore(now - this.windowMs);
      if (this.calls.length < this.max) {
        this.calls.push(now);
        return true;
      }
      const freeAt = this.calls[0]! + this.windowMs;
      if (freeAt > deadline) return false;
      await this.wait(freeAt - now);
    }
  }

  private forgetCallsBefore(time: number): void {
    while (this.calls.length && this.calls[0]! <= time) this.calls.shift();
  }
}
