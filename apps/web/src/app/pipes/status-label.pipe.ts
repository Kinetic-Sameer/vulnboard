import { Pipe, type PipeTransform } from '@angular/core';
import type { FindingStatus } from '@vulnboard/contracts';
import { STATUS_LABELS } from '../constants/labels';

@Pipe({ name: 'statusLabel' })
export class StatusLabelPipe implements PipeTransform {
  transform(status: FindingStatus | null | undefined): string {
    return status ? STATUS_LABELS[status] : '';
  }
}
