import { relativeTime } from './relative-time';

describe('relativeTime', () => {
  const now = Date.parse('2026-12-12T12:00:00Z');

  it('describes the future and the past in plain words', () => {
    expect(relativeTime('2026-12-15T12:00:00Z', now)).toBe('in 3 days');
    expect(relativeTime('2026-11-28T12:00:00Z', now)).toBe('2 weeks ago');
    expect(relativeTime('2026-12-12T11:00:00Z', now)).toBe('1 hour ago');
  });

  it('says "just now" for anything under a minute', () => {
    expect(relativeTime('2026-12-12T11:59:40Z', now)).toBe('just now');
  });
});
