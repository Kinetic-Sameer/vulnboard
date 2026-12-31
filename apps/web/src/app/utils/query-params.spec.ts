import { definedParams, splitList } from './query-params';

describe('query params', () => {
  it('splits a list and ignores empty parts', () => {
    expect(splitList('new,triaged,')).toEqual(['new', 'triaged']);
    expect(splitList(undefined)).toEqual([]);
  });

  it('leaves out everything that is not set', () => {
    expect(definedParams({ q: 'axios', status: '', overdue: null, severity: undefined })).toEqual({
      q: 'axios',
    });
  });
});
