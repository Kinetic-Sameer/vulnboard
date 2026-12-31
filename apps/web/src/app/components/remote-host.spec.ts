import { Component, signal } from '@angular/core';
import { TestBed } from '@angular/core/testing';
import type { MountFn } from '@vulnboard/contracts';
import { RemotesService } from '../services/remotes.service';
import { RemoteHost } from './remote-host';

interface Props {
  label: string;
}

@Component({
  imports: [RemoteHost],
  template: `<vb-remote name="fake" [props]="props()" />`,
})
class HostPage {
  readonly props = signal<Props>({ label: 'first' });
}

describe('RemoteHost', () => {
  const calls: string[] = [];
  const mount: MountFn<Props> = (el, props) => {
    el.textContent = props.label;
    calls.push(`mount:${props.label}`);
    return {
      update: (p) => {
        el.textContent = p.label;
        calls.push(`update:${p.label}`);
      },
      unmount: () => calls.push('unmount'),
    };
  };

  beforeEach(() => {
    calls.length = 0;
    TestBed.configureTestingModule({
      providers: [
        { provide: RemotesService, useValue: { load: () => Promise.resolve({ mount }) } },
      ],
    });
  });

  it('mounts into a shadow root, pushes new props and unmounts on destroy', async () => {
    const fixture = TestBed.createComponent(HostPage);
    await fixture.whenStable();
    await new Promise((r) => setTimeout(r));

    const outlet = fixture.nativeElement.querySelector('.outlet') as HTMLElement;
    expect(outlet.shadowRoot?.textContent).toBe('first');

    fixture.componentInstance.props.set({ label: 'second' });
    await fixture.whenStable();
    expect(outlet.shadowRoot?.textContent).toBe('second');

    fixture.destroy();
    expect(calls).toEqual(['mount:first', 'update:second', 'unmount']);
  });

  it('shows a fallback instead of breaking the page when a remote fails', async () => {
    TestBed.overrideProvider(RemotesService, {
      useValue: { load: () => Promise.reject(new Error('offline')) },
    });
    const spy = vi.spyOn(console, 'error').mockImplementation(() => undefined);
    const fixture = TestBed.createComponent(HostPage);
    await fixture.whenStable();
    await new Promise((r) => setTimeout(r));
    fixture.detectChanges();

    expect(fixture.nativeElement.textContent).toContain('could not be loaded');
    spy.mockRestore();
  });
});
