import type { Routes } from '@angular/router';
import { signedInGuard } from './guards/signed-in.guard';

export const routes: Routes = [
  {
    path: '',
    title: 'VulnBoard: vulnerability triage that keeps up',
    loadComponent: () => import('./features/landing/landing').then((module) => module.LandingPage),
  },
  {
    path: 'login',
    title: 'Sign in | VulnBoard',
    loadComponent: () => import('./features/login/login').then((module) => module.LoginPage),
  },
  {
    path: 'weaknesses',
    title: 'Weakness guide | VulnBoard',
    loadComponent: () =>
      import('./features/weaknesses/weaknesses').then((module) => module.WeaknessesPage),
  },
  {
    path: 'app',
    canActivate: [signedInGuard],
    loadComponent: () => import('./features/shell/shell').then((module) => module.Shell),
    children: [
      { path: '', pathMatch: 'full', redirectTo: 'overview' },
      {
        path: 'overview',
        title: 'Overview | VulnBoard',
        loadComponent: () =>
          import('./features/dashboard/dashboard').then((module) => module.DashboardPage),
      },
      {
        path: 'board',
        title: 'Board | VulnBoard',
        loadComponent: () => import('./features/board/board').then((module) => module.BoardPage),
      },
      {
        path: 'findings',
        title: 'Findings | VulnBoard',
        loadComponent: () =>
          import('./features/findings/findings').then((module) => module.FindingsPage),
      },
      {
        path: 'findings/:id',
        title: 'Finding | VulnBoard',
        loadComponent: () =>
          import('./features/findings/finding-detail').then((module) => module.FindingDetailPage),
      },
      {
        path: 'intel',
        title: 'Threat intel | VulnBoard',
        loadComponent: () => import('./features/intel/intel').then((module) => module.IntelPage),
      },
      {
        path: 'import',
        title: 'Import a scan | VulnBoard',
        loadComponent: () =>
          import('./features/import/import-scan').then((module) => module.ImportScanPage),
      },
      {
        path: 'account',
        title: 'Your account | VulnBoard',
        loadComponent: () =>
          import('./features/account/account').then((module) => module.AccountPage),
      },
    ],
  },
  {
    path: '**',
    title: 'Not found | VulnBoard',
    loadComponent: () =>
      import('./features/landing/not-found').then((module) => module.NotFoundPage),
  },
];
