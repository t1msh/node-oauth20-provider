import type { HttpResponse } from 'oauth20-provider';
import { CONSENT_SECURITY_HEADERS } from '../shared/constants.ts';

export function json(result: HttpResponse, head = false): Response {
  const headers = new Headers(result.headers);
  if (!headers.has('content-type')) headers.set('content-type', 'application/json');
  return new Response(head ? null : JSON.stringify(result.body), { status: result.status, headers });
}

/** Copy headers even when the host returns an immutable response. */
export function secureConsent(response: Response): Response {
  const headers = new Headers(response.headers);
  for (const [name, value] of Object.entries(CONSENT_SECURITY_HEADERS)) headers.set(name, value);
  return new Response(response.body, { status: response.status, statusText: response.statusText, headers });
}

export function methodNotAllowed(allow: string): Response {
  return new Response(null, { status: 405, headers: { Allow: allow } });
}
