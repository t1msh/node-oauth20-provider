import type { Request, Response } from 'express';
import { BODY_TOO_LARGE_STATUS } from '../shared/constants.ts';
import { validateFormContentType } from '../../../src/protocol/validation.ts';
import { header } from '../../../src/protocol/request.ts';
import { decodeBody, requestHeaders } from '../shared/request.ts';

/** Do not send another response after the connection or response has ended. */
export function responseClosed(response: Response): boolean {
  return response.destroyed || response.writableEnded;
}

/** Reject parsed objects, unsupported charsets and invalid bytes before any host hook. */
export function rawForm(request: Request): string | undefined {
  try {
    validateFormContentType(header(requestHeaders(request), 'content-type'));
    return decodeBody(request.body);
  } catch { return undefined; }
}

/** Express body-parser marks the size limit distinctly from malformed payloads. */
export function bodyTooLarge(error: unknown): boolean {
  return error !== null && typeof error === 'object' && 'status' in error && error.status === BODY_TOO_LARGE_STATUS;
}
