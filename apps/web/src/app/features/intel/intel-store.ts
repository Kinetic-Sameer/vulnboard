import { HttpClient } from '@angular/common/http';
import { computed, inject } from '@angular/core';
import {
  patchState,
  signalStore,
  withComputed,
  withHooks,
  withMethods,
  withState,
} from '@ngrx/signals';
import { rxMethod } from '@ngrx/signals/rxjs-interop';
import type { CveSearchResult, KevList, KevRanking } from '@vulnboard/contracts';
import {
  catchError,
  concat,
  distinctUntilChanged,
  map,
  of,
  pipe,
  switchMap,
  tap,
  timer,
  type Observable,
} from 'rxjs';
import { errorMessage } from '../../core/api';

export type Loadable<T> =
  { status: 'loading' } | { status: 'ready'; value: T } | { status: 'error'; message: string };

/** Idle until there is enough text to search for. */
export type SearchState = { status: 'idle' } | Loadable<CveSearchResult>;

interface IntelState {
  kev: Loadable<KevList>;
  ranking: Loadable<KevRanking>;
  text: string;
  search: SearchState;
  showAllRanked: boolean;
}

export const MIN_SEARCH_LENGTH = 3;
export const SEARCH_DELAY_MS = 500;
export const RANKED_SHOWN = 20;

const LOADING = { status: 'loading' } as const;

/** Turns a request into the states the page shows. It never fails, so a retry always works. */
function loadable<T>(request: Observable<T>): Observable<Loadable<T>> {
  return concat(
    of(LOADING),
    request.pipe(
      map((value) => ({ status: 'ready', value }) as const),
      catchError((err: unknown) => of({ status: 'error', message: errorMessage(err) } as const)),
    ),
  );
}

/** State of the threat intel page. Provided by the page, so it starts fresh on each visit. */
export const IntelStore = signalStore(
  withState<IntelState>({
    kev: LOADING,
    ranking: LOADING,
    text: '',
    search: { status: 'idle' },
    showAllRanked: false,
  }),
  withComputed(({ ranking, showAllRanked }) => ({
    rankedItems: computed(() => {
      const state = ranking();
      if (state.status !== 'ready') return [];
      return showAllRanked() ? state.value.items : state.value.items.slice(0, RANKED_SHOWN);
    }),
  })),
  withMethods((store, http = inject(HttpClient)) => {
    const runSearch = rxMethod<{ text: string; now: boolean }>(
      pipe(
        map(({ text, now }) => ({ text: text.trim(), now })),
        distinctUntilChanged((a, b) => a.text === b.text && !b.now),
        // Every change drops the search before it, even while waiting for the
        // typing to stop, so a slow old answer can never replace a newer one.
        switchMap(({ text, now }): Observable<SearchState> => {
          if (text.length < MIN_SEARCH_LENGTH) return of({ status: 'idle' });
          const request = http.get<CveSearchResult>('/api/intel/cves', { params: { q: text } });
          return loadable(now ? request : timer(SEARCH_DELAY_MS).pipe(switchMap(() => request)));
        }),
        tap((search) => patchState(store, { search })),
      ),
    );

    return {
      loadKev: rxMethod<void>(
        pipe(
          switchMap(() => loadable(http.get<KevList>('/api/intel/kev'))),
          tap((kev) => patchState(store, { kev })),
        ),
      ),
      loadRanking: rxMethod<void>(
        pipe(
          switchMap(() => loadable(http.get<KevRanking>('/api/intel/kev/ranked'))),
          tap((ranking) => patchState(store, { ranking })),
        ),
      ),
      /** Searches once the typing stops. */
      type(text: string): void {
        patchState(store, { text });
        runSearch({ text, now: false });
      },
      /** Searches at once: for Enter and for trying again. */
      searchNow(): void {
        runSearch({ text: store.text(), now: true });
      },
      toggleRanked(): void {
        patchState(store, ({ showAllRanked }) => ({ showAllRanked: !showAllRanked }));
      },
    };
  }),
  withHooks({
    onInit(store) {
      store.loadKev();
      store.loadRanking();
    },
  }),
);
