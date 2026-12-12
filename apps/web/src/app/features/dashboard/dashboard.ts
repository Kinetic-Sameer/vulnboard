import { ChangeDetectionStrategy, Component, computed, inject } from '@angular/core';
import { httpResource } from '@angular/common/http';
import { RouterLink } from '@angular/router';
import {
  OPEN_STATUSES,
  type Finding,
  type Page,
  type RiskSummary,
  type RiskSummaryProps,
} from '@vulnboard/contracts';
import { Projects } from '../../core/projects';
import { RelativeTimePipe } from '../../shared/labels';
import { RemoteHost } from '../../shared/remote-host';
import { SeverityBadge } from '../../shared/severity-badge';

@Component({
  selector: 'vb-dashboard',
  imports: [RouterLink, RemoteHost, SeverityBadge, RelativeTimePipe],
  changeDetection: ChangeDetectionStrategy.OnPush,
  templateUrl: './dashboard.html',
  styleUrl: './dashboard.scss',
})
export class Dashboard {
  protected readonly projects = inject(Projects);
  private readonly projectId = computed(() => this.projects.current()?.id);

  protected readonly summary = httpResource<RiskSummary>(() => {
    const projectId = this.projectId();
    return projectId ? { url: '/api/summary', params: { projectId } } : undefined;
  });

  protected readonly overdue = httpResource<Page<Finding>>(() => {
    const projectId = this.projectId();
    return projectId
      ? { url: '/api/findings', params: { projectId, overdue: 'true', sort: 'due', pageSize: 5 } }
      : undefined;
  });

  protected readonly openCount = computed(() => {
    const s = this.summary.value();
    return s ? OPEN_STATUSES.reduce((n, status) => n + s.byStatus[status], 0) : 0;
  });

  protected readonly urgentCount = computed(() => {
    const s = this.summary.value();
    return s ? s.bySeverity.critical + s.bySeverity.high : 0;
  });

  /** What the React risk-summary remote receives. */
  protected readonly remoteProps = computed<RiskSummaryProps | null>(() => {
    const summary = this.summary.value();
    return summary ? { summary, findingsHref: '/app/findings' } : null;
  });
}
