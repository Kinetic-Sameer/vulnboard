import { readJsonFile } from './json-file';

describe('readJsonFile', () => {
  it('returns the parsed content', async () => {
    const file = await readJsonFile(new File(['{"site":[]}'], 'zap.json'));
    expect(file).toEqual({ name: 'zap.json', size: 11, content: { site: [] } });
  });

  it('explains what is wrong with a file it cannot use', async () => {
    await expect(readJsonFile(new File(['<xml/>'], 'zap.xml'))).rejects.toThrow(
      'zap.xml is not valid JSON',
    );
    const large = new File([new Uint8Array(5 * 1024 * 1024 + 1)], 'large.json');
    await expect(readJsonFile(large)).rejects.toThrow('larger than 5 MB');
  });
});
