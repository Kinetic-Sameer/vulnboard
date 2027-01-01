import {
  ChangeDetectionStrategy,
  Component,
  computed,
  inject,
  linkedSignal,
  signal,
} from '@angular/core';
import { httpResource } from '@angular/common/http';
import { RouterLink } from '@angular/router';
import { CdkDrag, CdkDropList, CdkDropListGroup, type CdkDragDrop } from '@angular/cdk/drag-drop';
import {
  canTransition,
  TRANSITIONS,
  type Finding,
  type FindingStatus,
  type Page,
} from '@vulnboard/contracts';
import { ApiService } from '../../services/api.service';
import { errorMessage, isConflict } from '../../utils/error-message';
import { ProjectsService } from '../../services/projects.service';
import { SessionService } from '../../services/session.service';
import { RelativeTimePipe } from '../../pipes/relative-time.pipe';
import { StatusLabelPipe } from '../../pipes/status-label.pipe';
import { SeverityBadge } from '../../components/severity-badge';

export const BOARD_COLUMNS: readonly FindingStatus[] = ['new', 'triaged', 'in_progress', 'fixed'];

/** Statuses a card can move to from the board itself. Accepting a risk needs a note, so it lives on the detail page. */
export function boardMoves(from: FindingStatus): FindingStatus[] {
  return TRANSITIONS[from].filter((to) => BOARD_COLUMNS.includes(to));
}

function matchesSearch(card: Finding, searchText: string): boolean {
  const searchable = [card.title, card.component, card.cve].filter(Boolean).join(' ');
  return searchable.toLowerCase().includes(searchText);
}

@Component({
  selector: 'vb-board',
  imports: [
    RouterLink,
    CdkDropListGroup,
    CdkDropList,
    CdkDrag,
    SeverityBadge,
    StatusLabelPipe,
    RelativeTimePipe,
  ],
  changeDetection: ChangeDetectionStrategy.OnPush,
  templateUrl: './board.html',
  styleUrl: './board.scss',
})
export class BoardPage {
  private readonly api = inject(ApiService);
  protected readonly session = inject(SessionService);
  protected readonly projects = inject(ProjectsService);
  protected readonly columns = BOARD_COLUMNS;
  protected readonly boardMoves = boardMoves;

  protected readonly source = httpResource<Page<Finding>>(() => {
    const projectId = this.projects.current()?.id;
    return projectId
      ? {
          url: '/api/findings',
          params: { projectId, status: BOARD_COLUMNS.join(','), sort: 'severity', pageSize: 200 },
        }
      : undefined;
  });

  /** Local copy so moves show instantly; it resets whenever the server data reloads. */
  protected readonly cards = linkedSignal(() => this.source.value()?.items ?? []);
  protected readonly search = signal('');
  protected readonly message = signal<{ kind: 'error' | 'info'; text: string } | null>(null);

  protected readonly byColumn = computed(() => {
    const searchText = this.search().trim().toLowerCase();
    const groups = Object.fromEntries(
      this.columns.map((column) => [column, [] as Finding[]]),
    ) as Record<FindingStatus, Finding[]>;
    for (const card of this.cards()) {
      if (matchesSearch(card, searchText)) groups[card.status]?.push(card);
    }
    return groups;
  });

  protected readonly canEdit = computed(() => this.session.can('triager'));

  /** Only allow dropping where the workflow allows the move. */
  protected readonly allowDrop = (column: FindingStatus) => (drag: CdkDrag<Finding>) =>
    drag.data.status === column || canTransition(drag.data.status, column);

  protected onDrop(event: CdkDragDrop<FindingStatus, FindingStatus, Finding>): void {
    if (event.previousContainer === event.container) return;
    this.move(event.item.data, event.container.data);
  }

  protected onMoveSelect(card: Finding, event: Event): void {
    const select = event.target as HTMLSelectElement;
    const to = select.value as FindingStatus;
    select.value = '';
    if (to) this.move(card, to);
  }

  /** Optimistic: move the card now, put it back if the API says no. */
  private move(card: Finding, to: FindingStatus): void {
    const from = card.status;
    this.patchCard(card.id, { status: to });
    this.message.set(null);
    this.api.updateFinding(card.id, { status: to, expectedStatus: from }).subscribe({
      next: (saved) => this.patchCard(card.id, saved),
      error: (failure: unknown) => {
        this.patchCard(card.id, { status: from });
        this.message.set({
          kind: 'error',
          text: errorMessage(failure, 'That move could not be saved.'),
        });
        // Someone else changed it: reload so the board shows the truth.
        if (isConflict(failure)) this.source.reload();
      },
    });
  }

  private patchCard(id: string, change: Partial<Finding>): void {
    this.cards.update((cards) =>
      cards.map((card) => (card.id === id ? { ...card, ...change } : card)),
    );
  }
}
