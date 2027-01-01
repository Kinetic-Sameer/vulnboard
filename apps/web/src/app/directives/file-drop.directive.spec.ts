import { Component, signal } from '@angular/core';
import { TestBed } from '@angular/core/testing';
import { FileDropDirective } from './file-drop.directive';

@Component({
  imports: [FileDropDirective],
  template: `<div (vbFileDrop)="dropped.set($event)"></div>`,
})
class HostPage {
  readonly dropped = signal<File | null>(null);
}

describe('FileDropDirective', () => {
  it('marks the element while a file is over it, then hands over the file', async () => {
    const fixture = TestBed.createComponent(HostPage);
    await fixture.whenStable();
    const zone = fixture.nativeElement.querySelector('div') as HTMLElement;

    const over = new Event('dragover', { cancelable: true });
    zone.dispatchEvent(over);
    await fixture.whenStable();
    expect(over.defaultPrevented).toBe(true);
    expect(zone.classList).toContain('dragging');

    const file = new File(['{}'], 'report.json');
    const drop = Object.assign(new Event('drop', { cancelable: true }), {
      dataTransfer: { files: [file] },
    });
    zone.dispatchEvent(drop);
    await fixture.whenStable();
    expect(drop.defaultPrevented).toBe(true);
    expect(zone.classList).not.toContain('dragging');
    expect(fixture.componentInstance.dropped()).toBe(file);
  });
});
