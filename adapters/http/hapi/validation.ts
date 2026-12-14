import type { Request, ResponseObject } from '@hapi/hapi';
import { validateFormContentType } from '../../../src/protocol/validation.ts';
import { header } from '../../../src/protocol/request.ts';
import { BODY_TOO_LARGE_STATUS } from '../shared/constants.ts';
import { requestHeaders } from '../shared/request.ts';
import type { HapiConsentValue } from './contracts.ts';

/** Never prepare a second response after a transport disconnect or a direct host write. */
export function responseClosed(request: Request): boolean {
  return request.raw.res.destroyed || request.raw.res.writableEnded;
}

/** Decision requests use the same raw UTF-8 form transport as token exchanges. */
export function validateDecisionContentType(request: Request): void {
  const contentType = header(requestHeaders(request.raw.req), 'content-type');
  validateFormContentType(contentType);
}

/** Hapi reports size failures as a Boom output status; never expose its message. */
export function bodyTooLarge(error: unknown): boolean {
  if (!error || typeof error !== 'object' || !('output' in error)) return false;
  const output = error.output;
  return Boolean(output && typeof output === 'object' && 'statusCode' in output && output.statusCode === BODY_TOO_LARGE_STATUS);
}

/** Native response objects already carry toolkit state and cannot be wrapped twice. */
export function isNativeResponse(value: HapiConsentValue): value is ResponseObject {
  return value !== null && typeof value === 'object' && 'header' in value && typeof value.header === 'function'
    && 'code' in value && typeof value.code === 'function';
}
