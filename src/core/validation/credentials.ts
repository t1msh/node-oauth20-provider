import { OAuthError } from '../errors.ts';
import { BASIC_CREDENTIALS_PATTERN } from './constants.ts';
import type { ClientCredentials } from './contracts.ts';

export type { ClientCredentials } from './contracts.ts';

/** A request must not combine header and body client authentication methods. */
function assertSingleAuthenticationMethod(params: URLSearchParams): void {
  if (params.has('client_id') || params.has('client_secret')) throw new OAuthError('invalid_request');
}

/** Decode form-encoded credentials only after splitting the first colon. */
function decodeCredential(value: string): string {
  return decodeURIComponent(value.replace(/\+/g, ' '));
}

function basicCredentials(authorization: string): ClientCredentials {
  const match = BASIC_CREDENTIALS_PATTERN.exec(authorization);
  if (!match?.[1]) throw new OAuthError('invalid_client');
  try {
    const bytes = Buffer.from(match[1], 'base64');
    // Buffer decoding is permissive; canonical roundtrip rejects malformed Base64.
    if (bytes.toString('base64') !== match[1]) throw new Error('Invalid base64');
    const decoded = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
    const separator = decoded.indexOf(':');
    // A secret may itself contain colons, so split(':', 2) would lose data.
    if (separator < 0) throw new Error('Missing separator');
    const id = decodeCredential(decoded.slice(0, separator));
    const secret = decodeCredential(decoded.slice(separator + 1));
    if (!id || !secret) throw new Error('Empty credentials');
    return { id, secret, method: 'client_secret_basic' };
  } catch {
    // Never expose credentials or decoder messages in an OAuth error.
    throw new OAuthError('invalid_client');
  }
}

function bodyCredentials(params: URLSearchParams): ClientCredentials {
  const id = params.get('client_id');
  const secret = params.get('client_secret');
  if (!id || !secret) throw new OAuthError('invalid_client');
  return { id, secret, method: 'client_secret_post' };
}

export function credentials(params: URLSearchParams, authorization?: string): ClientCredentials {
  if (authorization === undefined) return bodyCredentials(params);
  assertSingleAuthenticationMethod(params);
  return basicCredentials(authorization);
}
