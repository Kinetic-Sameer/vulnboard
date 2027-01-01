import { ChangeDetectionStrategy, Component, computed, inject, signal } from '@angular/core';
import { httpResource } from '@angular/common/http';
import { NonNullableFormBuilder, ReactiveFormsModule, Validators } from '@angular/forms';
import { PASSWORD_MIN_LENGTH, type AccountOptions } from '@vulnboard/contracts';
import { firstValueFrom } from 'rxjs';
import { ApiService } from '../../services/api.service';
import { SessionService } from '../../services/session.service';
import { errorMessage } from '../../utils/error-message';

@Component({
  selector: 'vb-account',
  imports: [ReactiveFormsModule],
  changeDetection: ChangeDetectionStrategy.OnPush,
  templateUrl: './account.html',
  styleUrl: './account.scss',
})
export class AccountPage {
  private readonly api = inject(ApiService);
  protected readonly session = inject(SessionService);

  protected readonly options = httpResource<AccountOptions>(() => '/api/auth/options');
  protected readonly canChangePassword = computed(() => this.options.value()?.canChangePassword);

  protected readonly minLength = PASSWORD_MIN_LENGTH;
  protected readonly form = inject(NonNullableFormBuilder).group({
    currentPassword: ['', Validators.required],
    newPassword: ['', [Validators.required, Validators.minLength(PASSWORD_MIN_LENGTH)]],
    repeatedPassword: ['', Validators.required],
  });
  protected readonly busy = signal(false);
  protected readonly error = signal<string | null>(null);
  protected readonly saved = signal(false);

  protected async submit(): Promise<void> {
    this.saved.set(false);
    this.error.set(this.findMistake());
    if (this.error()) return;

    this.busy.set(true);
    try {
      const { currentPassword, newPassword } = this.form.getRawValue();
      await firstValueFrom(this.api.changePassword(currentPassword, newPassword));
      this.form.reset();
      this.saved.set(true);
    } catch (failure) {
      this.error.set(errorMessage(failure, 'Your password could not be changed.'));
    } finally {
      this.busy.set(false);
    }
  }

  private findMistake(): string | null {
    const { newPassword, repeatedPassword } = this.form.getRawValue();
    if (this.form.controls.newPassword.hasError('minlength')) {
      return `Use at least ${PASSWORD_MIN_LENGTH} characters for the new password.`;
    }
    if (this.form.invalid) return 'Fill in all three fields.';
    return newPassword === repeatedPassword ? null : 'The new passwords are not the same.';
  }
}
