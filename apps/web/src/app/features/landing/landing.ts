import { ChangeDetectionStrategy, Component } from '@angular/core';
import { RouterLink } from '@angular/router';
import { PublicHeader } from '../../components/public-header';

@Component({
  selector: 'vb-landing',
  imports: [RouterLink, PublicHeader],
  changeDetection: ChangeDetectionStrategy.OnPush,
  templateUrl: './landing.html',
  styleUrl: './landing.scss',
})
export class LandingPage {
  protected readonly steps = [
    {
      title: 'Import',
      text: 'Drop in the JSON from npm audit, OWASP ZAP or Trivy. VulnBoard works out which tool it came from.',
    },
    {
      title: 'De-duplicate',
      text: 'Each issue gets a stable fingerprint. Re-run the scan tomorrow and you get updates, not duplicates.',
    },
    {
      title: 'Triage to done',
      text: 'Move findings across the board, assign an owner and watch the SLA clock. If a fixed issue comes back, it reopens itself.',
    },
  ];

  protected readonly safeguards = [
    'Sessions in httpOnly, SameSite=Strict cookies, never in JavaScript',
    'Argon2id password hashing and a sign-in rate limit',
    'Origin checks on every change, on top of SameSite',
    'Viewer, triager and admin roles, enforced by the API',
    'Strict Content Security Policy: no inline or third-party scripts',
    'Every status change kept in an audit trail',
  ];
}
