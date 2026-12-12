import { ChangeDetectionStrategy, Component, inject, signal } from '@angular/core';
import { RouterLink } from '@angular/router';
import {
  detectSource,
  SCAN_SOURCES,
  type ImportResult,
  type ScanSource,
} from '@vulnboard/contracts';
import { Api, errorMessage } from '../../core/api';
import { Projects } from '../../core/projects';
import { Session } from '../../core/session';
import { SOURCE_LABELS } from '../../shared/labels';

const MAX_BYTES = 5 * 1024 * 1024;

interface PickedFile {
  name: string;
  size: number;
  report: unknown;
}

@Component({
  selector: 'vb-import-scan',
  imports: [RouterLink],
  changeDetection: ChangeDetectionStrategy.OnPush,
  templateUrl: './import-scan.html',
  styleUrl: './import-scan.scss',
})
export class ImportScan {
  private readonly api = inject(Api);
  protected readonly projects = inject(Projects);
  protected readonly session = inject(Session);

  protected readonly sources = SCAN_SOURCES;
  protected readonly sourceLabels = SOURCE_LABELS;

  protected readonly file = signal<PickedFile | null>(null);
  protected readonly source = signal<ScanSource | ''>('');
  protected readonly dragging = signal(false);
  protected readonly busy = signal(false);
  protected readonly error = signal<string | null>(null);
  protected readonly result = signal<ImportResult | null>(null);

  protected onPick(event: Event): void {
    const input = event.target as HTMLInputElement;
    const picked = input.files?.[0];
    input.value = '';
    if (picked) void this.read(picked);
  }

  protected onDrop(event: DragEvent): void {
    event.preventDefault();
    this.dragging.set(false);
    const picked = event.dataTransfer?.files[0];
    if (picked) void this.read(picked);
  }

  /** Parse in the browser first, so a wrong file is caught before anything is uploaded. */
  private async read(picked: File): Promise<void> {
    this.error.set(null);
    this.result.set(null);
    this.file.set(null);
    if (picked.size > MAX_BYTES) {
      this.error.set('That file is larger than 5 MB.');
      return;
    }
    try {
      const report: unknown = JSON.parse(await picked.text());
      this.file.set({ name: picked.name, size: picked.size, report });
      this.source.set(detectSource(report) ?? '');
      if (!this.source())
        this.error.set('We could not tell which scanner made this file. Pick it below.');
    } catch {
      this.error.set(
        `${picked.name} is not valid JSON. Export the report in JSON format and try again.`,
      );
    }
  }

  protected submit(): void {
    const file = this.file();
    const project = this.projects.current();
    const source = this.source();
    if (!file || !project || !source) return;

    this.busy.set(true);
    this.error.set(null);
    this.api
      .importScan(project.id, { fileName: file.name, source, report: file.report })
      .subscribe({
        next: (result) => {
          this.result.set(result);
          this.file.set(null);
          this.busy.set(false);
          this.projects.list.reload();
        },
        error: (err: unknown) => {
          this.error.set(errorMessage(err, 'The import failed.'));
          this.busy.set(false);
        },
      });
  }
}
