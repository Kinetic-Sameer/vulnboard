import { ChangeDetectionStrategy, Component, computed, input } from '@angular/core';
import type { Severity } from '@vulnboard/contracts';
import { SEVERITY_LABELS } from '../constants/labels';

@Component({
  selector: 'vb-severity',
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `<span class="badge" [attr.data-sev]="severity()"
    >{{ label() }}
    @if (score() !== null) {
      <b>{{ score() }}</b>
    }
  </span>`,
  styles: `
    .badge {
      display: inline-flex;
      align-items: center;
      gap: 5px;
      padding: 1px 8px;
      border-radius: 999px;
      font-size: 0.78rem;
      font-weight: 600;
      white-space: nowrap;
      color: var(--c);
      background: color-mix(in srgb, var(--c) 13%, transparent);
      border: 1px solid color-mix(in srgb, var(--c) 35%, transparent);
    }
    b {
      font-family: var(--font-mono);
      font-weight: 600;
    }
    [data-sev='critical'] {
      --c: var(--sev-critical);
    }
    [data-sev='high'] {
      --c: var(--sev-high);
    }
    [data-sev='medium'] {
      --c: var(--sev-medium);
    }
    [data-sev='low'] {
      --c: var(--sev-low);
    }
    [data-sev='info'] {
      --c: var(--sev-info);
    }
  `,
})
export class SeverityBadge {
  readonly severity = input.required<Severity>();
  readonly score = input<number | null>(null);
  protected readonly label = computed(() => SEVERITY_LABELS[this.severity()]);
}
