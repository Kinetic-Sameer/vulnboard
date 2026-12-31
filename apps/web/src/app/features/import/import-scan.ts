import { ChangeDetectionStrategy, Component, inject, signal } from '@angular/core';
import { RouterLink } from '@angular/router';
import {
  detectSource,
  SCAN_SOURCES,
  type ImportResult,
  type ScanSource,
} from '@vulnboard/contracts';
import { FileDropDirective } from '../../directives/file-drop.directive';
import { ApiService } from '../../services/api.service';
import { errorMessage } from '../../utils/error-message';
import { readJsonFile, type JsonFile } from '../../utils/json-file';
import { ProjectsService } from '../../services/projects.service';
import { SessionService } from '../../services/session.service';
import { SOURCE_LABELS } from '../../constants/labels';

@Component({
  selector: 'vb-import-scan',
  imports: [RouterLink, FileDropDirective],
  changeDetection: ChangeDetectionStrategy.OnPush,
  templateUrl: './import-scan.html',
  styleUrl: './import-scan.scss',
})
export class ImportScanPage {
  private readonly api = inject(ApiService);
  protected readonly projects = inject(ProjectsService);
  protected readonly session = inject(SessionService);

  protected readonly sources = SCAN_SOURCES;
  protected readonly sourceLabels = SOURCE_LABELS;

  protected readonly file = signal<JsonFile | null>(null);
  protected readonly source = signal<ScanSource | ''>('');
  protected readonly busy = signal(false);
  protected readonly error = signal<string | null>(null);
  protected readonly result = signal<ImportResult | null>(null);

  protected onPick(event: Event): void {
    const input = event.target as HTMLInputElement;
    const picked = input.files?.[0];
    // Cleared so that picking the same file again still counts as a change.
    input.value = '';
    if (picked) void this.open(picked);
  }

  /** Parse in the browser first, so a wrong file is caught before anything is uploaded. */
  protected async open(picked: File): Promise<void> {
    this.error.set(null);
    this.result.set(null);
    this.file.set(null);
    try {
      const file = await readJsonFile(picked);
      this.file.set(file);
      this.guessSource(file.content);
    } catch (error) {
      this.error.set((error as Error).message);
    }
  }

  private guessSource(report: unknown): void {
    const source = detectSource(report);
    this.source.set(source ?? '');
    if (!source) this.error.set('We could not tell which scanner made this file. Pick it below.');
  }

  protected submit(): void {
    const file = this.file();
    const project = this.projects.current();
    const source = this.source();
    if (!file || !project || !source) return;

    this.busy.set(true);
    this.error.set(null);
    this.api
      .importScan(project.id, { fileName: file.name, source, report: file.content })
      .subscribe({
        next: (result) => {
          this.result.set(result);
          this.file.set(null);
          this.busy.set(false);
          this.projects.list.reload();
        },
        error: (failure: unknown) => {
          this.error.set(errorMessage(failure, 'The import failed.'));
          this.busy.set(false);
        },
      });
  }
}
