// localStorage can be missing (SSR) or throw (private mode, blocked storage),
// and nothing we keep there is worth an error.

export function readStored(key: string): string | null {
  try {
    return globalThis.localStorage?.getItem(key) ?? null;
  } catch {
    return null;
  }
}

export function writeStored(key: string, value: string): void {
  try {
    globalThis.localStorage?.setItem(key, value);
  } catch {
    /* not important */
  }
}
