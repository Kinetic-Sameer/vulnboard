import { ChangeDetectionStrategy, Component, computed, inject, input } from '@angular/core';
import { httpResource } from '@angular/common/http';
import { Router, RouterLink } from '@angular/router';
import { SEVERITIES, STATUSES, type Finding, type Page } from '@vulnboard/contracts';
import { ProjectsService } from '../../services/projects.service';
import { SEVERITY_LABELS, STATUS_LABELS } from '../../constants/labels';
import { RelativeTimePipe } from '../../pipes/relative-time.pipe';
import { SourceLabelPipe } from '../../pipes/source-label.pipe';
import { StatusLabelPipe } from '../../pipes/status-label.pipe';
import { ExploitabilityBadges } from '../../components/exploitability-badges';
import { SeverityBadge } from '../../components/severity-badge';
import { definedParams, splitList } from '../../utils/query-params';

const PAGE_SIZE = 25;

/**
 * The filters live in the URL (?status=&severity=&q=...), so a filtered view
 * can be bookmarked or shared, and Back works the way people expect.
 */
@Component({
  selector: 'vb-findings',
  imports: [
    RouterLink,
    SeverityBadge,
    ExploitabilityBadges,
    StatusLabelPipe,
    SourceLabelPipe,
    RelativeTimePipe,
  ],
  changeDetection: ChangeDetectionStrategy.OnPush,
  templateUrl: './findings.html',
  styleUrl: './findings.scss',
})
export class FindingsPage {
  // Query params, bound by withComponentInputBinding.
  readonly status = input<string>();
  readonly severity = input<string>();
  readonly overdue = input<string>();
  readonly exploited = input<string>();
  readonly q = input<string>();
  readonly sort = input<string>();
  readonly page = input<string>();

  private readonly router = inject(Router);
  protected readonly projects = inject(ProjectsService);

  protected readonly statuses = STATUSES;
  protected readonly severities = SEVERITIES;
  protected readonly statusLabels = STATUS_LABELS;
  protected readonly severityLabels = SEVERITY_LABELS;

  protected readonly selectedStatuses = computed(() => splitList(this.status()));
  protected readonly selectedSeverities = computed(() => splitList(this.severity()));
  protected readonly pageNumber = computed(() => Math.max(1, Number(this.page()) || 1));

  protected readonly results = httpResource<Page<Finding>>(() => {
    const projectId = this.projects.current()?.id;
    return projectId
      ? { url: '/api/findings', params: { projectId, ...this.requestParams() } }
      : undefined;
  });

  private readonly requestParams = computed(() =>
    definedParams<string | number>({
      sort: this.sort() ?? 'severity',
      page: this.pageNumber(),
      pageSize: PAGE_SIZE,
      status: this.status(),
      severity: this.severity(),
      overdue: this.overdue() === 'true' ? 'true' : null,
      exploited: this.exploited() === 'true' ? 'true' : null,
      q: this.q(),
    }),
  );

  protected readonly pageCount = computed(() => {
    const results = this.results.value();
    return results ? Math.max(1, Math.ceil(results.total / results.pageSize)) : 1;
  });

  protected readonly hasFilters = computed(() =>
    [this.status(), this.severity(), this.overdue(), this.exploited(), this.q()].some(Boolean),
  );

  protected toggle(param: 'status' | 'severity', value: string): void {
    const current = param === 'status' ? this.selectedStatuses() : this.selectedSeverities();
    const next = current.includes(value)
      ? current.filter((selected) => selected !== value)
      : [...current, value];
    this.setParams({ [param]: next.join(',') || null });
  }

  protected toggleOnly(param: 'overdue' | 'exploited'): void {
    this.setParams({ [param]: this[param]() === 'true' ? null : 'true' });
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
