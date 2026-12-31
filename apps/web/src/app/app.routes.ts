import type { Routes } from '@angular/router';
import { signedInGuard } from './guards/signed-in.guard';

export const routes: Routes = [
  {
    path: '',
    title: 'VulnBoard: vulnerability triage that keeps up',
    loadComponent: () => import('./features/landing/landing').then((m) => m.LandingPage),
  },
  {
    path: 'login',
    title: 'Sign in | VulnBoard',
    loadComponent: () => import('./features/login/login').then((m) => m.LoginPage),
  },
  {
    path: 'app',
    canActivate: [signedInGuard],
    loadComponent: () => import('./features/shell/shell').then((m) => m.Shell),
    children: [
      { path: '', pathMatch: 'full', redirectTo: 'overview' },
      {
        path: 'overview',
        title: 'Overview | VulnBoard',
        loadComponent: () => import('./features/dashboard/dashboard').then((m) => m.DashboardPage),
      },
      {
        path: 'board',
        title: 'Board | VulnBoard',
        loadComponent: () => import('./features/board/board').then((m) => m.BoardPage),
      },
      {
        path: 'findings',
        title: 'Findings | VulnBoard',
        loadComponent: () => import('./features/findings/findings').then((m) => m.FindingsPage),
      },
      {
        path: 'findings/:id',
        title: 'Finding | VulnBoard',
        loadComponent: () =>
          import('./features/findings/finding-detail').then((m) => m.FindingDetailPage),
      },
      {
        path: 'intel',
        title: 'Threat intel | VulnBoard',
        loadComponent: () => import('./features/intel/intel').then((m) => m.IntelPage),
      },
      {
        path: 'import',
        title: 'Import a scan | VulnBoard',
        loadComponent: () => import('./features/import/import-scan').then((m) => m.ImportScanPage),
      },
    ],
  },
  {
    path: '**',
    title: 'Not found | VulnBoard',
    loadComponent: () => import('./features/landing/not-found').then((m) => m.NotFoundPage),
  },
];
