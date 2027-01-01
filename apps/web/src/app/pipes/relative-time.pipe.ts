import { Pipe, type PipeTransform } from '@angular/core';
import { relativeTime } from '../utils/relative-time';

@Pipe({ name: 'relative' })
export class RelativeTimePipe implements PipeTransform {
  transform(isoDate: string | null | undefined): string {
    return isoDate ? relativeTime(isoDate) : '';
  }
}
