import { Pipe, type PipeTransform } from '@angular/core';
import { formatProbability } from '../utils/probability';

@Pipe({ name: 'probability' })
export class ProbabilityPipe implements PipeTransform {
  transform(probability: number): string {
    return formatProbability(probability);
  }
}
