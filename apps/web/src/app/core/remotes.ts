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
export class Remotes {
  private manifest: Promise<Record<string, string>> | null = null;
  private readonly modules = new Map<string, Promise<RemoteModule<unknown>>>();

  load<P>(name: string): Promise<RemoteModule<P>> {
    let mod = this.modules.get(name);
    if (!mod) {
      mod = this.url(name).then(
        (url) => import(/* @vite-ignore */ url) as Promise<RemoteModule<unknown>>,
      );
      // Let a failed load be retried on the next attempt instead of caching the failure.
      mod.catch(() => this.modules.delete(name));
      this.modules.set(name, mod);
    }
    return mod as Promise<RemoteModule<P>>;
  }

  private async url(name: string): Promise<string> {
    this.manifest ??= fetch('/remotes.json').then((r) => {
      if (!r.ok) throw new Error(`Remote manifest returned ${r.status}`);
      return r.json() as Promise<Record<string, string>>;
    });
    const url = (await this.manifest)[name];
    if (!url) throw new Error(`No remote called "${name}" in remotes.json`);
    // Only same-origin modules: a manifest entry must never pull in third-party code.
    const resolved = new URL(url, location.origin);
    if (resolved.origin !== location.origin) throw new Error(`Remote "${name}" is not same-origin`);
    return resolved.href;
  }
}
