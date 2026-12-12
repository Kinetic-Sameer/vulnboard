import { Injectable, computed, effect, inject, signal } from '@angular/core';
import { httpResource } from '@angular/common/http';
import type { Project } from '@vulnboard/contracts';
import { Session } from './session';

const STORAGE_KEY = 'vb.project';

/** The project the user is working in, shared by every page. */
@Injectable({ providedIn: 'root' })
export class Projects {
  private readonly session = inject(Session);

  readonly list = httpResource<Project[]>(
    () => (this.session.signedIn() ? '/api/projects' : undefined),
    {
      defaultValue: [],
    },
  );

  private readonly chosenId = signal<string | null>(readStored());

  readonly current = computed<Project | null>(() => {
    const projects = this.list.value();
    return projects.find((p) => p.id === this.chosenId()) ?? projects[0] ?? null;
  });

  constructor() {
    effect(() => {
      const id = this.current()?.id;
      if (id) writeStored(id);
    });
  }

  select(id: string): void {
    this.chosenId.set(id);
  }
}

// localStorage can be missing (SSR) or throw (private mode, blocked storage).
function readStored(): string | null {
  try {
    return globalThis.localStorage?.getItem(STORAGE_KEY) ?? null;
  } catch {
    return null;
  }
}
function writeStored(id: string): void {
  try {
    globalThis.localStorage?.setItem(STORAGE_KEY, id);
  } catch {
    /* not important */
  }
}
