import { Directive, output, signal } from '@angular/core';

/** Turns an element into a place to drop one file. It has the `dragging` class while a file is over it. */
@Directive({
  selector: '[vbFileDrop]',
  host: {
    '[class.dragging]': 'dragging()',
    '(dragover)': 'onDragOver($event)',
    '(dragleave)': 'dragging.set(false)',
    '(drop)': 'onDrop($event)',
  },
})
export class FileDropDirective {
  readonly vbFileDrop = output<File>();
  protected readonly dragging = signal(false);

  protected onDragOver(event: DragEvent): void {
    // Without this the browser opens the file instead.
    event.preventDefault();
    this.dragging.set(true);
  }

  protected onDrop(event: DragEvent): void {
    event.preventDefault();
    this.dragging.set(false);
    const file = event.dataTransfer?.files[0];
    if (file) this.vbFileDrop.emit(file);
  }
}
