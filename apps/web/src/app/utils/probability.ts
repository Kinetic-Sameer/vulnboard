/** "42%", "0.3%", "<0.1%". Very small and very large chances never round to 0% or 100%. */
export function formatProbability(probability: number): string {
  const percent = probability * 100;
  if (isBetween(percent, 0, 0.1)) return '<0.1%';
  if (isBetween(percent, 99.9, 100)) return '>99.9%';
  return `${roundPercent(percent)}%`;
}

/** One decimal only where it matters: below 10% and near certainty. */
function roundPercent(percent: number): string {
  const needsDecimal = percent < 10 || percent > 99;
  return percent.toFixed(needsDecimal ? 1 : 0).replace(/\.0$/, '');
}

function isBetween(value: number, low: number, high: number): boolean {
  return value > low && value < high;
}
