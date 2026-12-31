import { Injectable, computed, effect, inject, signal } from '@angular/core';
import { httpResource } from '@angular/common/http';
import type { Project } from '@vulnboard/contracts';
import { readStored, writeStored } from '../utils/local-storage';
import { SessionService } from './session.service';

const STORAGE_KEY = 'vb.project';

/** The project the user is working in, shared by every page. */
@Injectable({ providedIn: 'root' })
export class ProjectsService {
  private readonly session = inject(SessionService);

  readonly list = httpResource<Project[]>(
    () => (this.session.signedIn() ? '/api/projects' : undefined),
    {
      defaultValue: [],
    },
  );

  private readonly chosenId = signal<string | null>(readStored(STORAGE_KEY));

  readonly current = computed<Project | null>(() => {
    const projects = this.list.value();
    return projects.find((project) => project.id === this.chosenId()) ?? projects[0] ?? null;
  });

  constructor() {
    effect(() => {
      const id = this.current()?.id;
      if (id) writeStored(STORAGE_KEY, id);
    });
  }

  select(id: string): void {
    this.chosenId.set(id);
  }
}
