import { DatePipe, DecimalPipe } from '@angular/common';
import { ChangeDetectionStrategy, Component, inject } from '@angular/core';
import { ProbabilityPipe, RelativeTimePipe } from '../../shared/labels';
import { SeverityBadge } from '../../shared/severity-badge';
import { IntelStore, RANKED_SHOWN } from './intel-store';

@Component({
  selector: 'vb-intel',
  imports: [DatePipe, DecimalPipe, ProbabilityPipe, RelativeTimePipe, SeverityBadge],
  providers: [IntelStore],
  changeDetection: ChangeDetectionStrategy.OnPush,
  templateUrl: './intel.html',
  styleUrl: './intel.scss',
})
export class Intel {
  protected readonly store = inject(IntelStore);
  protected readonly rankedShown = RANKED_SHOWN;
  protected readonly placeholders = [1, 2, 3, 4, 5];

  protected nvdUrl(cve: string): string {
    return `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(cve)}`;
  }
}
