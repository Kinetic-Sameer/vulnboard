/** Like `Promise.all(items.map(transform))`, but with at most `limit` running at once. Keeps the order. */
export async function mapConcurrently<T, R>(
  items: T[],
  limit: number,
  transform: (item: T) => Promise<R>,
): Promise<R[]> {
  const results: R[] = [];
  // Every worker takes its next item from the same list.
  const remaining = items.entries();
  const worker = async () => {
    for (const [index, item] of remaining) results[index] = await transform(item);
  };
  await Promise.all(Array.from({ length: limit }, worker));
  return results;
}
