const formatter = new Intl.RelativeTimeFormat('en-GB', { numeric: 'auto' });

const SECONDS_IN_UNIT: [Intl.RelativeTimeFormatUnit, number][] = [
  ['year', 31_536_000],
  ['month', 2_592_000],
  ['week', 604_800],
  ['day', 86_400],
  ['hour', 3_600],
  ['minute', 60],
];

/** "in 3 days", "2 weeks ago". `now` is a parameter so tests do not depend on the clock. */
export function relativeTime(isoDate: string, now = Date.now()): string {
  const secondsAway = (Date.parse(isoDate) - now) / 1000;
  for (const [unit, seconds] of SECONDS_IN_UNIT) {
    if (Math.abs(secondsAway) >= seconds) {
      return formatter.format(Math.round(secondsAway / seconds), unit);
    }
  }
  return 'just now';
}
