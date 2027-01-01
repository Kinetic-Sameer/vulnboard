import { HttpErrorResponse, type HttpInterceptorFn } from '@angular/common/http';
import { inject } from '@angular/core';
import { catchError, throwError } from 'rxjs';
import { SessionService } from '../services/session.service';

/** A 401 from any call except the session check itself means "sign in again". */
export const sessionExpiryInterceptor: HttpInterceptorFn = (request, next) => {
  const session = inject(SessionService);
  const isAuthCall = request.url.startsWith('/api/auth/');
  return next(request).pipe(
    catchError((error: unknown) => {
      if (isUnauthorised(error) && !isAuthCall) session.expire();
      return throwError(() => error);
    }),
  );
};

function isUnauthorised(error: unknown): boolean {
  return error instanceof HttpErrorResponse && error.status === 401;
}
