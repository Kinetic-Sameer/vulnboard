import { WEAKNESS_GUIDES } from '../constants/weakness-guide';
import { findWeaknessGuide } from './weakness-guide';

describe('weakness guide', () => {
  it('finds a guide by CWE, and nothing when there is none', () => {
    expect(findWeaknessGuide('CWE-79')?.name).toContain('XSS');
    expect(findWeaknessGuide('CWE-7')).toBeNull();
    expect(findWeaknessGuide(null)).toBeNull();
  });

  it('lists each weakness once, in order', () => {
    const numbers = WEAKNESS_GUIDES.map((guide) => Number(guide.cwe.replace('CWE-', '')));
    expect(numbers).toEqual([...new Set(numbers)].sort((a, b) => a - b));
  });
});
