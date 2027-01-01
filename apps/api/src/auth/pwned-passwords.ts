import { createHash } from 'node:crypto';
import { z } from 'zod';
import type { Logger } from 'pino';
import { SourceClient, SourceError, type ClientDeps } from '../intel/source-client.js';
import { HttpError } from '../utils/errors.js';

// One "REST_OF_HASH:COUNT" per line, with Windows line endings.
const hashList = z.string().regex(/^[0-9A-F]{35}:\d+(\r?\n|$)/);

const PREFIX_LENGTH = 5;

/** Looks passwords up in Pwned Passwords, a public list of passwords from data breaches. */
export class PwnedPasswords {
  private readonly client: SourceClient;

  constructor(
    private readonly logger: Logger,
    deps: ClientDeps,
  ) {
    this.client = new SourceClient(
      {
        name: 'Pwned Passwords',
        baseUrl: 'https://api.pwnedpasswords.com',
        format: 'text',
        limit: { max: 60, windowMs: 60_000 },
        // Hides how many matches there were from anyone who can see the size of the answer.
        headers: { 'add-padding': 'true' },
        // Someone is waiting for their password to be saved.
        timeoutMs: 3_000,
        budgetMs: 5_000,
        retries: 1,
      },
      deps,
    );
  }

  /** Throws when the password is known from a breach. */
  async refuseBreached(password: string): Promise<void> {
    if (await this.isBreached(password)) {
      throw new HttpError(422, 'This password has appeared in a data breach, so it is easy to guess. Choose another.');
    }
  }

  /** Answers no when Pwned Passwords is down: the slow hash and the sign-in limit still protect the account. */
  private async isBreached(password: string): Promise<boolean> {
    try {
      return await this.lookUp(password);
    } catch (error) {
      if (!(error instanceof SourceError)) throw error;
      this.logger.warn({ status: error.status, reason: error.message }, 'Password saved without a breach check');
      return false;
    }
  }

  /** Only the first 5 characters of the hash are sent. They match hundreds of passwords, and we look for ours in the answer. */
  private async lookUp(password: string): Promise<boolean> {
    // SHA-1 is how the list is indexed. Passwords are stored with argon2id.
    const hash = createHash('sha1').update(password).digest('hex').toUpperCase();
    const list = await this.client.request(`/range/${hash.slice(0, PREFIX_LENGTH)}`, hashList);
    const match = list.split(/\r?\n/).find((line) => line.startsWith(`${hash.slice(PREFIX_LENGTH)}:`));
    // Padding lines have a count of 0.
    return match !== undefined && !match.endsWith(':0');
  }
}
