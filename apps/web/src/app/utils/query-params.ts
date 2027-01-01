/** "a,b" from the URL to ['a', 'b']. */
export function splitList(value: string | undefined): string[] {
  return value ? value.split(',').filter(Boolean) : [];
}

/** Drops the entries that are not set, so they are left out of a request. */
export function definedParams<T>(params: Record<string, T | null | undefined>): Record<string, T> {
  const isSet = (entry: [string, T | null | undefined]): entry is [string, T] => Boolean(entry[1]);
  return Object.fromEntries(Object.entries(params).filter(isSet));
}
