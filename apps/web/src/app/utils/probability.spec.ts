import { formatProbability } from './probability';

describe('formatProbability', () => {
  it('keeps small and near-certain chances apart from 0% and 100%', () => {
    expect([0, 0.0004, 0.012, 0.42, 0.99844, 0.9996, 1].map(formatProbability)).toEqual([
      '0%',
      '<0.1%',
      '1.2%',
      '42%',
      '99.8%',
      '>99.9%',
      '100%',
    ]);
  });
});
