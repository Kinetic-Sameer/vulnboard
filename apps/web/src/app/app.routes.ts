import type { Routes } from '@angular/router';
import { signedIn } from './core/auth';

export const routes: Routes = [
  {
    path: '',
    title: 'VulnBoard: vulnerability triage that keeps up',
    loadComponent: () => import('./features/landing/landing').then((m) => m.Landing),
  },
  {
    path: 'login',
    title: 'Sign in | VulnBoard',
    loadComponent: () => import('./features/login/login').then((m) => m.Login),
  },
  {
    path: 'app',
    canActivate: [signedIn],
    loadComponent: () => import('./features/shell/shell').then((m) => m.Shell),
    children: [
      { path: '', pathMatch: 'full', redirectTo: 'overview' },
      {
        path: 'overview',
        title: 'Overview | VulnBoard',
        loadComponent: () => import('./features/dashboard/dashboard').then((m) => m.Dashboard),
      },
      {
        path: 'board',
        title: 'Board | VulnBoard',
        loadComponent: () => import('./features/board/board').then((m) => m.Board),
      },
      {
        path: 'findings',
        title: 'Findings | VulnBoard',
        loadComponent: () => import('./features/findings/findings').then((m) => m.Findings),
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
        loadComponent: () => import('./features/intel/intel').then((m) => m.Intel),
      },
      {
        path: 'import',
        title: 'Import a scan | VulnBoard',
        loadComponent: () => import('./features/import/import-scan').then((m) => m.ImportScan),
      },
    ],
  },
  {
    path: '**',
    title: 'Not found | VulnBoard',
    loadComponent: () => import('./features/landing/not-found').then((m) => m.NotFound),
  },
];
