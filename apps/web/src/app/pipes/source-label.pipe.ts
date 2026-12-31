import { Pipe, type PipeTransform } from '@angular/core';
import type { ScanSource } from '@vulnboard/contracts';
import { SOURCE_LABELS } from '../constants/labels';

@Pipe({ name: 'sourceLabel' })
export class SourceLabelPipe implements PipeTransform {
  transform(source: ScanSource): string {
    return SOURCE_LABELS[source];
  }
}
