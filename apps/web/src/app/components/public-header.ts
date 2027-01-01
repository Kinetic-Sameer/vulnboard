import { ChangeDetectionStrategy, Component } from '@angular/core';
import { RouterLink } from '@angular/router';

/** The top bar of the pages that need no account. */
@Component({
  selector: 'vb-public-header',
  imports: [RouterLink],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <header>
      <a class="brand" routerLink="/">
        <img src="favicon.svg" alt="" width="24" height="24" />
        VulnBoard
      </a>
      <nav aria-label="Main">
        <a routerLink="/weaknesses">Weakness guide</a>
        <a class="btn" routerLink="/login">Sign in</a>
      </nav>
    </header>
  `,
  styles: `
    header {
      display: flex;
      justify-content: space-between;
      align-items: center;
      flex-wrap: wrap;
      gap: 8px 16px;
      padding: 18px 0;
    }
    .brand {
      display: inline-flex;
      align-items: center;
      gap: 8px;
      font-weight: 700;
      font-size: 1.1rem;
      color: var(--text);
      text-decoration: none;
    }
    nav {
      display: flex;
      align-items: center;
      gap: 16px;
    }
  `,
})
export class PublicHeader {}
