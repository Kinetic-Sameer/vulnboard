import { ChangeDetectionStrategy, Component, computed, input } from '@angular/core';
import { RouterLink } from '@angular/router';
import type { Finding } from '@vulnboard/contracts';
import { cweUrl } from '../../utils/reference-links';
import { findWeaknessGuide, weaknessAnchor } from '../../utils/weakness-guide';

/** What to do about a finding: the scanner's fix, then advice for the kind of weakness. */
@Component({
  selector: 'vb-fix-guide',
  imports: [RouterLink],
  changeDetection: ChangeDetectionStrategy.OnPush,
  templateUrl: './fix-guide.html',
  styles: `
    :host {
      display: grid;
      gap: 12px;
    }
  `,
})
export class FixGuide {
  readonly finding = input.required<Pick<Finding, 'cwe' | 'fixAvailable'>>();

  protected readonly guide = computed(() => findWeaknessGuide(this.finding().cwe));
  protected readonly cweUrl = cweUrl;
  protected readonly weaknessAnchor = weaknessAnchor;
}
