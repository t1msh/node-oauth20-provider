import { invalidBodyResponse, identityRequiredResponse } from '../shared/response.ts';
import type { Response } from 'express';
import type { HttpResponse } from '../../../src/core/types.ts';
import { CONSENT_PRIVACY_HEADERS, CSP_HEADER, DEFAULT_CONSENT_CSP } from '../shared/constants.ts';
import { responseClosed } from './validation.ts';

export function send(response: Response, result: HttpResponse): void {
  if (responseClosed(response)) return;
  for (const [name, value] of Object.entries(result.headers)) response.setHeader(name, value);
  response.status(result.status).json(result.body);
}

export function invalidBody(response: Response, tooLarge = false): void {
  send(response, invalidBodyResponse(tooLarge));
}

export function identityRequired(response: Response): void {
  send(response, identityRequiredResponse());
}

export function consentHeaders(response: Response): void {
  for (const [name, value] of Object.entries(CONSENT_PRIVACY_HEADERS)) response.setHeader(name, value);
  if (!response.hasHeader(CSP_HEADER)) response.setHeader(CSP_HEADER, DEFAULT_CONSENT_CSP);
}
