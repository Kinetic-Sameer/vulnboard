import { Injectable } from '@angular/core';
import type { MountFn } from '@vulnboard/contracts';

interface RemoteModule<P> {
  mount: MountFn<P>;
}

/**
 * Loads micro-frontends at runtime. /remotes.json maps a remote's name to the
 * URL of an ES module that exports `mount(element, props)`. The host never
 * imports a remote at build time, so a remote can be released on its own and
 * written in any framework (risk-summary is React).
 */
@Injectable({ providedIn: 'root' })
export class RemotesService {
  private manifest: Promise<Record<string, string>> | null = null;
  private readonly modules = new Map<string, Promise<RemoteModule<unknown>>>();

  load<P>(name: string): Promise<RemoteModule<P>> {
    const loaded = this.modules.get(name) ?? this.importModule(name);
    return loaded as Promise<RemoteModule<P>>;
  }

  private importModule(name: string): Promise<RemoteModule<unknown>> {
    const loading = this.moduleUrl(name).then(
      (url) => import(/* @vite-ignore */ url) as Promise<RemoteModule<unknown>>,
    );
    // Let a failed load be retried on the next attempt instead of caching the failure.
    loading.catch(() => this.modules.delete(name));
    this.modules.set(name, loading);
    return loading;
  }

  private async moduleUrl(name: string): Promise<string> {
    this.manifest ??= fetchManifest();
    const path = (await this.manifest)[name];
    if (!path) throw new Error(`No remote called "${name}" in remotes.json`);
    // Only same-origin modules: a manifest entry must never pull in third-party code.
    const url = new URL(path, location.origin);
    if (url.origin !== location.origin) throw new Error(`Remote "${name}" is not same-origin`);
    return url.href;
  }
}

async function fetchManifest(): Promise<Record<string, string>> {
  const response = await fetch('/remotes.json');
  if (!response.ok) throw new Error(`Remote manifest returned ${response.status}`);
  return response.json();
}
