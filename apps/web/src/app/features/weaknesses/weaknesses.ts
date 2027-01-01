import { ChangeDetectionStrategy, Component } from '@angular/core';
import { PublicHeader } from '../../components/public-header';
import { WEAKNESS_GUIDES } from '../../constants/weakness-guide';
import { cweUrl } from '../../utils/reference-links';
import { weaknessAnchor } from '../../utils/weakness-guide';

@Component({
  selector: 'vb-weaknesses',
  imports: [PublicHeader],
  changeDetection: ChangeDetectionStrategy.OnPush,
  templateUrl: './weaknesses.html',
  styleUrl: './weaknesses.scss',
})
export class WeaknessesPage {
  protected readonly guides = WEAKNESS_GUIDES;
  protected readonly cweUrl = cweUrl;
  protected readonly weaknessAnchor = weaknessAnchor;
}
