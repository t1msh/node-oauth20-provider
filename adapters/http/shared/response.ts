import type { AuthorizationResult, ConsentChallenge, HttpResponse } from 'oauth20-provider';
import { BODY_TOO_LARGE_STATUS, IDENTITY_REQUIRED_STATUS, INVALID_BODY_STATUS, NO_CACHE_HEADERS } from './constants.ts';

export function invalidBodyResponse(tooLarge = false): HttpResponse {
  return {
    status: tooLarge ? BODY_TOO_LARGE_STATUS : INVALID_BODY_STATUS,
    headers: NO_CACHE_HEADERS,
    body: { error: 'invalid_request', error_description: tooLarge ? 'Request body is too large' : 'Invalid request body' },
  };
}

export function identityRequiredResponse(): HttpResponse {
  return {
    status: IDENTITY_REQUIRED_STATUS,
    headers: NO_CACHE_HEADERS,
    body: { error: 'access_denied', error_description: 'An authenticated browser session is required.' },
  };
}

/** A challenge is rendered by the host. A completed response is forwarded unchanged. */
export function consentChallenge(result: AuthorizationResult): result is ConsentChallenge {
  return 'kind' in result && result.kind === 'consent';
}
