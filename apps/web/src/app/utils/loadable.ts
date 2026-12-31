import { catchError, concat, map, of, type Observable } from 'rxjs';
import { errorMessage } from './error-message';

export type Loadable<T> =
  { status: 'loading' } | { status: 'ready'; value: T } | { status: 'error'; message: string };

export const LOADING = { status: 'loading' } as const;

/** Turns a request into the states a page shows. It never fails, so a retry always works. */
export function toLoadable<T>(request: Observable<T>): Observable<Loadable<T>> {
  const outcome = request.pipe(
    map((value) => ({ status: 'ready', value }) as const),
    catchError((error: unknown) => of({ status: 'error', message: errorMessage(error) } as const)),
  );
  return concat(of(LOADING), outcome);
}
