import { DatePipe, DecimalPipe } from '@angular/common';
import { ChangeDetectionStrategy, Component, inject } from '@angular/core';
import { ProbabilityPipe } from '../../pipes/probability.pipe';
import { RelativeTimePipe } from '../../pipes/relative-time.pipe';
import { SeverityBadge } from '../../components/severity-badge';
import { nvdUrl } from '../../utils/reference-links';
import { IntelStore, RANKED_SHOWN } from './intel-store';

@Component({
  selector: 'vb-intel',
  imports: [DatePipe, DecimalPipe, ProbabilityPipe, RelativeTimePipe, SeverityBadge],
  providers: [IntelStore],
  changeDetection: ChangeDetectionStrategy.OnPush,
  templateUrl: './intel.html',
  styleUrl: './intel.scss',
})
export class IntelPage {
  protected readonly store = inject(IntelStore);
  protected readonly rankedShown = RANKED_SHOWN;
  protected readonly placeholders = [1, 2, 3, 4, 5];
  protected readonly nvdUrl = nvdUrl;
}
