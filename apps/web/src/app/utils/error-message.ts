interface ApiFailure {
  status?: number;
  error?: { error?: unknown };
}

/** Pulls the user-facing message out of an API error response. */
export function errorMessage(
  failure: unknown,
  fallback = 'Something went wrong. Please try again.',
): string {
  const message = (failure as ApiFailure)?.error?.error;
  return typeof message === 'string' ? message : fallback;
}

/** The API answers 409 when someone else changed the finding first. */
export function isConflict(failure: unknown): boolean {
  return (failure as ApiFailure)?.status === 409;
}
