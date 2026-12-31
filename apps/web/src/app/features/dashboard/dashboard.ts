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
import { ProjectsService } from '../../services/projects.service';
import { RelativeTimePipe } from '../../pipes/relative-time.pipe';
import { RemoteHost } from '../../components/remote-host';
import { SeverityBadge } from '../../components/severity-badge';

@Component({
  selector: 'vb-dashboard',
  imports: [RouterLink, RemoteHost, SeverityBadge, RelativeTimePipe],
  changeDetection: ChangeDetectionStrategy.OnPush,
  templateUrl: './dashboard.html',
  styleUrl: './dashboard.scss',
})
export class DashboardPage {
  protected readonly projects = inject(ProjectsService);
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
    const byStatus = this.summary.value()?.byStatus;
    return byStatus ? OPEN_STATUSES.reduce((total, status) => total + byStatus[status], 0) : 0;
  });

  protected readonly urgentCount = computed(() => {
    const bySeverity = this.summary.value()?.bySeverity;
    return bySeverity ? bySeverity.critical + bySeverity.high : 0;
  });

  /** What the React risk-summary remote receives. */
  protected readonly remoteProps = computed<RiskSummaryProps | null>(() => {
    const summary = this.summary.value();
    return summary ? { summary, findingsHref: '/app/findings' } : null;
  });
}
