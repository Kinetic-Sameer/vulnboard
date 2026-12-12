import { HttpClient } from '@angular/common/http';
import { Injectable, inject } from '@angular/core';
import type {
  FindingDetail,
  FindingStatus,
  ImportResult,
  Project,
  ScanSource,
  User,
} from '@vulnboard/contracts';
import type { Observable } from 'rxjs';

export interface FindingChange {
  status?: FindingStatus;
  assigneeId?: string | null;
  note?: string;
  expectedStatus?: FindingStatus;
}

/** Thin, typed wrapper over the REST API for anything that changes data. Reads use httpResource. */
@Injectable({ providedIn: 'root' })
export class Api {
  private readonly http = inject(HttpClient);

  login(email: string, password: string): Observable<User> {
    return this.http.post<User>('/api/auth/login', { email, password });
  }

  logout(): Observable<void> {
    return this.http.post<void>('/api/auth/logout', {});
  }

  me(): Observable<User> {
    return this.http.get<User>('/api/auth/me');
  }

  projects(): Observable<Project[]> {
    return this.http.get<Project[]>('/api/projects');
  }

  updateFinding(id: string, change: FindingChange): Observable<FindingDetail> {
    return this.http.patch<FindingDetail>(`/api/findings/${id}`, change);
  }

  importScan(
    projectId: string,
    body: { fileName: string; source?: ScanSource; report: unknown },
  ): Observable<ImportResult> {
    return this.http.post<ImportResult>(`/api/projects/${projectId}/scans`, body);
  }
}

/** Pulls the user-facing message out of an API error response. */
export function errorMessage(
  err: unknown,
  fallback = 'Something went wrong. Please try again.',
): string {
  const body = (err as { error?: { error?: unknown } })?.error;
  return typeof body?.error === 'string' ? body.error : fallback;
}
