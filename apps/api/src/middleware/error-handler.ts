import type { ErrorRequestHandler } from 'express';
import { HttpError } from '../utils/errors.js';

/** Errors from express.json(), by the `type` it puts on them. */
const BODY_ERRORS: Record<string, HttpError> = {
  'entity.too.large': new HttpError(413, 'That file is too large. The limit is 5 MB.'),
  'entity.parse.failed': new HttpError(400, 'The request body is not valid JSON'),
};

/** Turns any error into a JSON answer. Details of unexpected ones only go to the log. */
export const errorHandler: ErrorRequestHandler = (error, req, res, _next) => {
  const known = error instanceof HttpError ? error : BODY_ERRORS[error?.type];
  if (known) {
    res.status(known.status).json({ error: known.message, details: known.details });
    return;
  }
  req.log.error({ err: error }, 'Unhandled error');
  res.status(500).json({ error: 'Something went wrong on our side' });
};
