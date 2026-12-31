import { ChangeDetectionStrategy, Component } from '@angular/core';
import { RouterLink } from '@angular/router';

@Component({
  selector: 'vb-not-found',
  imports: [RouterLink],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <main class="page">
      <h1>Page not found</h1>
      <p class="muted">The link may be old, or the page may have moved.</p>
      <p><a routerLink="/app">Go to your board</a></p>
    </main>
  `,
})
export class NotFoundPage {}
