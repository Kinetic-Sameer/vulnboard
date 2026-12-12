import { ChangeDetectionStrategy, Component, computed, inject, input } from '@angular/core';
import { httpResource } from '@angular/common/http';
import { Router, RouterLink } from '@angular/router';
import { SEVERITIES, STATUSES, type Finding, type Page } from '@vulnboard/contracts';
import { Projects } from '../../core/projects';
import {
  RelativeTimePipe,
  SEVERITY_LABELS,
  SourceLabelPipe,
  STATUS_LABELS,
  StatusLabelPipe,
} from '../../shared/labels';
import { SeverityBadge } from '../../shared/severity-badge';

const PAGE_SIZE = 25;

/**
 * The filters live in the URL (?status=&severity=&q=...), so a filtered view
 * can be bookmarked or shared, and Back works the way people expect.
 */
@Component({
  selector: 'vb-findings',
  imports: [RouterLink, SeverityBadge, StatusLabelPipe, SourceLabelPipe, RelativeTimePipe],
  changeDetection: ChangeDetectionStrategy.OnPush,
  templateUrl: './findings.html',
  styleUrl: './findings.scss',
})
export class Findings {
  // Query params, bound by withComponentInputBinding.
  readonly status = input<string>();
  readonly severity = input<string>();
  readonly overdue = input<string>();
  readonly q = input<string>();
  readonly sort = input<string>();
  readonly page = input<string>();

  private readonly router = inject(Router);
  protected readonly projects = inject(Projects);

  protected readonly statuses = STATUSES;
  protected readonly severities = SEVERITIES;
  protected readonly statusLabels = STATUS_LABELS;
  protected readonly severityLabels = SEVERITY_LABELS;

  protected readonly selectedStatuses = computed(() => splitList(this.status()));
  protected readonly selectedSeverities = computed(() => splitList(this.severity()));
  protected readonly pageNumber = computed(() => Math.max(1, Number(this.page()) || 1));

  protected readonly results = httpResource<Page<Finding>>(() => {
    const projectId = this.projects.current()?.id;
    if (!projectId) return undefined;
    const params: Record<string, string | number> = {
      projectId,
      sort: this.sort() ?? 'severity',
      page: this.pageNumber(),
      pageSize: PAGE_SIZE,
    };
    if (this.status()) params['status'] = this.status()!;
    if (this.severity()) params['severity'] = this.severity()!;
    if (this.overdue() === 'true') params['overdue'] = 'true';
    if (this.q()) params['q'] = this.q()!;
    return { url: '/api/findings', params };
  });

  protected readonly pageCount = computed(() => {
    const r = this.results.value();
    return r ? Math.max(1, Math.ceil(r.total / r.pageSize)) : 1;
  });

  protected readonly hasFilters = computed(
    () => !!(this.status() || this.severity() || this.overdue() || this.q()),
  );

  protected toggle(param: 'status' | 'severity', value: string): void {
    const current = param === 'status' ? this.selectedStatuses() : this.selectedSeverities();
    const next = current.includes(value) ? current.filter((v) => v !== value) : [...current, value];
    this.setParams({ [param]: next.join(',') || null });
  }

  protected setParams(params: Record<string, string | null>): void {
    // Any filter change starts again from page 1.
    void this.router.navigate([], {
      queryParams: { page: null, ...params },
      queryParamsHandling: 'merge',
    });
  }

  protected goToPage(page: number): void {
    void this.router.navigate([], { queryParams: { page }, queryParamsHandling: 'merge' });
  }

  protected clear(): void {
    void this.router.navigate([], { queryParams: {} });
  }
}

function splitList(value: string | undefined): string[] {
  return value ? value.split(',').filter(Boolean) : [];
}
