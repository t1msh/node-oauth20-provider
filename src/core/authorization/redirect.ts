import { OAuthError } from '../errors.ts';
import { errorResponse, response } from '../../protocol/response.ts';
import type { Client, HttpResponse } from '../types.ts';
import type { RedirectTarget } from './contracts.ts';
import { LOOPBACK_HOSTS, RESPONSE_FIELDS } from './constants.ts';

/** Validate the registered string before trusting it for success or error redirects. */
export function validateAuthorizationRedirect(uri: string, client: Client): void {
  if (typeof uri !== 'string' || !client.redirectUris?.includes(uri) || uri.includes('#') || uri.includes('*')) {
    throw new OAuthError('invalid_request');
  }
  try {
    const url = new URL(uri);
    const permittedProtocol = url.protocol === 'https:'
      || (url.protocol === 'http:' && LOOPBACK_HOSTS.has(url.hostname));
    if (!permittedProtocol || url.username || url.password) throw new Error('Unsafe redirect');
  } catch {
    throw new OAuthError('invalid_request');
  }
}

export function authorizationTarget(record: { redirectUri: string; state?: string; issuer?: string }): RedirectTarget {
  return { uri: record.redirectUri, ...(record.state === undefined ? {} : { state: record.state }),
    ...(record.issuer === undefined ? {} : { issuer: record.issuer }) };
}

/** Keep the registered wire encoding, including repeated names and signed query data. */
function isRegisteredParameter(field: string): boolean {
  const name = new URLSearchParams('?' + field).keys().next().value;
  for (const reserved of RESPONSE_FIELDS) if (reserved === name) return false;
  return true;
}

export function authorizationRedirect(target: RedirectTarget, values: Record<string, string>): HttpResponse {
  const uri = new URL(target.uri);
  const query = uri.search ? uri.search.slice(1).split('&').filter(isRegisteredParameter) : [];
  const parameters = new URLSearchParams(values);
  if (target.issuer !== undefined) parameters.set('iss', target.issuer);
  if (target.state !== undefined) parameters.set('state', target.state);
  query.push(parameters.toString());
  uri.search = query.join('&');
  return response(302, {}, { Location: uri.href, 'Referrer-Policy': 'no-referrer' });
}

/** An error can redirect only after the caller established a trusted target. */
export function authorizationFailure(error: unknown, target?: RedirectTarget): HttpResponse {
  const result = errorResponse(error, 'token');
  if (!target) return result;
  return authorizationRedirect(target, {
    error: String(result.body.error),
    ...(typeof result.body.error_description === 'string' ? { error_description: result.body.error_description } : {}),
  });
}
