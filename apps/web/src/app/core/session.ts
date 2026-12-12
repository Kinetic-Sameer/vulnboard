import { Injectable, computed, inject, signal } from '@angular/core';
import { Router } from '@angular/router';
import type { Role, User } from '@vulnboard/contracts';
import { firstValueFrom } from 'rxjs';
import { Api } from './api';

const RANK: Record<Role, number> = { viewer: 0, triager: 1, admin: 2 };

/**
 * Who is signed in. The session itself lives in an httpOnly cookie the app
 * cannot read, so the source of truth is GET /api/auth/me.
 */
@Injectable({ providedIn: 'root' })
export class Session {
  private readonly api = inject(Api);
  private readonly router = inject(Router);

  private readonly _user = signal<User | null>(null);
  private checked: Promise<User | null> | null = null;

  readonly user = this._user.asReadonly();
  readonly signedIn = computed(() => this._user() !== null);

  /** Asks the API once per page load; later callers share the answer. */
  restore(): Promise<User | null> {
    this.checked ??= firstValueFrom(this.api.me()).then(
      (u) => {
        this._user.set(u);
        return u;
      },
      () => null,
    );
    return this.checked;
  }

  async login(email: string, password: string): Promise<User> {
    const user = await firstValueFrom(this.api.login(email, password));
    this._user.set(user);
    this.checked = Promise.resolve(user);
    return user;
  }

  async logout(): Promise<void> {
    await firstValueFrom(this.api.logout()).catch(() => undefined);
    this.expire();
  }

  /** Called when the API says the session is gone (401). */
  expire(): void {
    this._user.set(null);
    this.checked = Promise.resolve(null);
    void this.router.navigate(['/login'], { queryParams: { returnUrl: this.router.url } });
  }

  can(minimum: Role): boolean {
    const user = this._user();
    return !!user && RANK[user.role] >= RANK[minimum];
  }
}
