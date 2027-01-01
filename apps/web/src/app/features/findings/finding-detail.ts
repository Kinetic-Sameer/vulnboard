import { ChangeDetectionStrategy, Component, computed, inject, input, signal } from '@angular/core';
import { httpResource } from '@angular/common/http';
import { DatePipe, PercentPipe } from '@angular/common';
import { FormsModule } from '@angular/forms';
import { RouterLink } from '@angular/router';
import {
  TRANSITIONS,
  type FindingDetail,
  type FindingStatus,
  type User,
} from '@vulnboard/contracts';
import { ApiService, type FindingChange } from '../../services/api.service';
import { errorMessage, isConflict } from '../../utils/error-message';
import { cweUrl } from '../../utils/reference-links';
import { SessionService } from '../../services/session.service';
import { RelativeTimePipe } from '../../pipes/relative-time.pipe';
import { SourceLabelPipe } from '../../pipes/source-label.pipe';
import { StatusLabelPipe } from '../../pipes/status-label.pipe';
import { ExploitabilityBadges } from '../../components/exploitability-badges';
import { SeverityBadge } from '../../components/severity-badge';
import { FixGuide } from './fix-guide';

@Component({
  selector: 'vb-finding-detail',
  imports: [
    RouterLink,
    FormsModule,
    DatePipe,
    SeverityBadge,
    ExploitabilityBadges,
    FixGuide,
    PercentPipe,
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

  private readonly api = inject(ApiService);
  protected readonly session = inject(SessionService);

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
    const finding = this.finding.value();
    return finding ? TRANSITIONS[finding.status] : [];
  });

  protected readonly noteRequired = computed(() => this.nextStatus() === 'accepted_risk');

  protected readonly hasNote = computed(() => this.note().trim() !== '');
  protected readonly hasTriageInput = computed(() => this.nextStatus() !== '' || this.hasNote());

  protected readonly cweUrl = computed(() => {
    const cwe = this.finding.value()?.cwe;
    return cwe ? cweUrl(cwe) : null;
  });

  protected saveStatus(): void {
    if (!this.finding.value() || !this.hasTriageInput()) return;
    if (this.noteRequired() && !this.hasNote()) {
      this.error.set('Say why the risk is acceptable. The note is kept in the history.');
      return;
    }
    this.save({ ...this.statusChange(), note: this.note() || undefined }, () => {
      this.nextStatus.set('');
      this.note.set('');
    });
  }

  /** The status the user saw goes along, so the API can refuse if someone else moved it first. */
  private statusChange(): FindingChange {
    const status = this.nextStatus();
    return status ? { status, expectedStatus: this.finding.value()?.status } : {};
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
      error: (failure: unknown) => {
        this.error.set(errorMessage(failure, 'That change could not be saved.'));
        this.saving.set(false);
        if (isConflict(failure)) this.finding.reload();
      },
    });
  }
}
