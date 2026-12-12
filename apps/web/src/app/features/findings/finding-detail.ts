import { ChangeDetectionStrategy, Component, computed, inject, input, signal } from '@angular/core';
import { httpResource } from '@angular/common/http';
import { DatePipe } from '@angular/common';
import { FormsModule } from '@angular/forms';
import { RouterLink } from '@angular/router';
import {
  TRANSITIONS,
  type FindingDetail,
  type FindingStatus,
  type User,
} from '@vulnboard/contracts';
import { Api, errorMessage, type FindingChange } from '../../core/api';
import { Session } from '../../core/session';
import { RelativeTimePipe, SourceLabelPipe, StatusLabelPipe } from '../../shared/labels';
import { SeverityBadge } from '../../shared/severity-badge';

@Component({
  selector: 'vb-finding-detail',
  imports: [
    RouterLink,
    FormsModule,
    DatePipe,
    SeverityBadge,
    StatusLabelPipe,
    SourceLabelPipe,
    RelativeTimePipe,
  ],
  changeDetection: ChangeDetectionStrategy.OnPush,
  templateUrl: './finding-detail.html',
  styleUrl: './finding-detail.scss',
})
export class FindingDetailPage {
  /** Route param, bound by withComponentInputBinding. */
  readonly id = input.required<string>();

  private readonly api = inject(Api);
  protected readonly session = inject(Session);

  protected readonly finding = httpResource<FindingDetail>(() => `/api/findings/${this.id()}`);
  protected readonly users = httpResource<User[]>(
    () => (this.session.can('triager') ? '/api/users' : undefined),
    {
      defaultValue: [],
    },
  );

  protected readonly nextStatus = signal<FindingStatus | ''>('');
  protected readonly note = signal('');
  protected readonly saving = signal(false);
  protected readonly error = signal<string | null>(null);

  protected readonly allowedMoves = computed(() => {
    const f = this.finding.value();
    return f ? TRANSITIONS[f.status] : [];
  });

  protected readonly noteRequired = computed(() => this.nextStatus() === 'accepted_risk');

  protected readonly cweUrl = computed(() => {
    const cwe = this.finding.value()?.cwe;
    return cwe ? `https://cwe.mitre.org/data/definitions/${cwe.replace('CWE-', '')}.html` : null;
  });

  protected saveStatus(): void {
    const f = this.finding.value();
    const status = this.nextStatus();
    if (!f) return;
    if (!status && !this.note().trim()) return;
    if (this.noteRequired() && !this.note().trim()) {
      this.error.set('Say why the risk is acceptable. The note is kept in the history.');
      return;
    }
    this.save(
      { ...(status ? { status, expectedStatus: f.status } : {}), note: this.note() || undefined },
      () => {
        this.nextStatus.set('');
        this.note.set('');
      },
    );
  }

  protected assign(event: Event): void {
    const value = (event.target as HTMLSelectElement).value;
    this.save({ assigneeId: value || null });
  }

  private save(change: FindingChange, done?: () => void): void {
    this.saving.set(true);
    this.error.set(null);
    this.api.updateFinding(this.id(), change).subscribe({
      next: (updated) => {
        this.finding.set(updated);
        this.saving.set(false);
        done?.();
      },
      error: (err: unknown) => {
        this.error.set(errorMessage(err, 'That change could not be saved.'));
        this.saving.set(false);
        if ((err as { status?: number }).status === 409) this.finding.reload();
      },
    });
  }
}
