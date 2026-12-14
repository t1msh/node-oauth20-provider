import { invalidBodyResponse, identityRequiredResponse } from '../shared/response.ts';
import type { Lifecycle, Request, ResponseObject, ResponseToolkit } from '@hapi/hapi';
import type { HttpResponse } from '../../../src/core/types.ts';
import { CONSENT_PRIVACY_HEADERS, CSP_HEADER, DEFAULT_CONSENT_CSP } from '../shared/constants.ts';
import type { HapiConsentValue } from './contracts.ts';
import { bodyTooLarge, isNativeResponse, responseClosed } from './validation.ts';

/** Core status and headers remain intact when represented by a native Hapi response. */
export function httpResponse(h: ResponseToolkit, result: HttpResponse): ResponseObject {
  const response = h.response(result.body).code(result.status);
  for (const [name, value] of Object.entries(result.headers)) response.header(name, value);
  return response;
}

export function identityRequired(h: ResponseToolkit): ResponseObject {
  return httpResponse(h, identityRequiredResponse());
}

/** Payload errors must use the OAuth envelope without framework internals. */
export function payloadFailure(request: Request, h: ResponseToolkit, error?: Error): Lifecycle.ReturnValueTypes {
  if (responseClosed(request)) return h.abandon;
  return httpResponse(h, invalidBodyResponse(bodyTooLarge(error))).takeover();
}

/** Consent never enters caches and inherits browser response protections. */
export function consentResponse(h: ResponseToolkit, rendered: HapiConsentValue): ResponseObject {
  if (rendered instanceof Error) throw rendered;
  const response = isNativeResponse(rendered) ? rendered : rendered === null ? h.response() : h.response(rendered);
  for (const [name, value] of Object.entries(CONSENT_PRIVACY_HEADERS)) response.header(name, value);
  response.header(CSP_HEADER, DEFAULT_CONSENT_CSP, { override: false });
  return response;
}
