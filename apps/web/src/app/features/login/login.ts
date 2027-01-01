import { ChangeDetectionStrategy, Component, inject, input, signal } from '@angular/core';
import { NonNullableFormBuilder, ReactiveFormsModule, Validators } from '@angular/forms';
import { Router, RouterLink } from '@angular/router';
import { errorMessage } from '../../utils/error-message';
import { SessionService } from '../../services/session.service';

@Component({
  selector: 'vb-login',
  imports: [ReactiveFormsModule, RouterLink],
  changeDetection: ChangeDetectionStrategy.OnPush,
  templateUrl: './login.html',
  styleUrl: './login.scss',
})
export class LoginPage {
  /** Bound from ?returnUrl= by withComponentInputBinding. */
  readonly returnUrl = input<string>();

  private readonly session = inject(SessionService);
  private readonly router = inject(Router);

  protected readonly form = inject(NonNullableFormBuilder).group({
    email: ['', [Validators.required, Validators.email]],
    password: ['', Validators.required],
  });
  protected readonly busy = signal(false);
  protected readonly error = signal<string | null>(null);

  protected async submit(): Promise<void> {
    if (this.form.invalid) {
      this.form.markAllAsTouched();
      return;
    }
    this.busy.set(true);
    this.error.set(null);
    try {
      const { email, password } = this.form.getRawValue();
      await this.session.login(email, password);
      await this.router.navigateByUrl(this.safeReturnUrl());
    } catch (failure) {
      this.error.set(
        errorMessage(failure, 'Could not sign in. Check your connection and try again.'),
      );
    } finally {
      this.busy.set(false);
    }
  }

  /** Only follow in-app paths, so ?returnUrl= cannot send people to another site. */
  private safeReturnUrl(): string {
    const url = this.returnUrl();
    return url?.startsWith('/app') ? url : '/app';
  }
}
