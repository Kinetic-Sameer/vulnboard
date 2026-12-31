import {
  ChangeDetectionStrategy,
  Component,
  DestroyRef,
  ElementRef,
  afterNextRender,
  effect,
  inject,
  input,
  signal,
  viewChild,
} from '@angular/core';
import type { RemoteHandle } from '@vulnboard/contracts';
import { RemotesService } from '../services/remotes.service';

/**
 * Renders a micro-frontend from remotes.json inside a shadow root, so its
 * styles cannot leak into the host and the host's cannot leak in. Props are
 * pushed to the remote whenever the `props` input changes.
 */
@Component({
  selector: 'vb-remote',
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <div #outlet class="outlet" [attr.aria-busy]="state() === 'loading'"></div>
    @if (state() === 'loading') {
      <p class="note muted">Loading {{ label() }}...</p>
    } @else if (state() === 'failed') {
      <p class="note alert error" role="alert">
        {{ label() }} could not be loaded. The rest of the page still works.
      </p>
    }
  `,
  styles: `
    :host {
      display: block;
    }
    .note {
      padding: 12px 0;
    }
  `,
})
export class RemoteHost<P> {
  readonly name = input.required<string>();
  readonly props = input.required<P>();
  readonly label = input('This panel');

  private readonly remotes = inject(RemotesService);
  private readonly outlet = viewChild.required<ElementRef<HTMLElement>>('outlet');
  protected readonly state = signal<'loading' | 'ready' | 'failed'>('loading');
  private handle: RemoteHandle<P> | null = null;

  constructor() {
    // Remotes are browser-only. afterNextRender never runs during SSR.
    afterNextRender(() => this.mountRemote());

    effect(() => {
      const props = this.props();
      this.handle?.update(props);
    });

    inject(DestroyRef).onDestroy(() => this.handle?.unmount());
  }

  private async mountRemote(): Promise<void> {
    try {
      const remote = await this.remotes.load<P>(this.name());
      const root = this.outlet().nativeElement.attachShadow({ mode: 'open' });
      const mountPoint = document.createElement('div');
      root.append(mountPoint);
      this.handle = remote.mount(mountPoint, this.props());
      this.state.set('ready');
    } catch (error) {
      console.error(`Remote "${this.name()}" failed to load`, error);
      this.state.set('failed');
    }
  }
}
