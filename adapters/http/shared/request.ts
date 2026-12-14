import type { IncomingMessage } from 'node:http';
import type { HttpHeaders } from 'oauth20-provider';
import { OAuthError } from '../../../src/core/errors.ts';

/** Prefer wire pairs to preserve repeated Authorization and Content-Type fields. */
export function requestHeaders(request: IncomingMessage): HttpHeaders {
  const raw = request.rawHeaders;
  // Hapi's injection transport only supplies normalized headers.
  if (!raw?.length) return { ...request.headers };
  const result: Record<string, string | readonly string[]> = Object.create(null);
  for (let index = 0; index < raw.length; index += 2) {
    const name = raw[index]?.toLowerCase();
    const value = raw[index + 1];
    if (name === undefined || value === undefined) continue;
    const previous = result[name];
    if (previous === undefined) result[name] = value;
    else if (typeof previous === 'string') result[name] = [previous, value];
    else result[name] = [...previous, value];
  }
  return result;
}

/** Preserve repeated query parameters for the protocol parser. */
export function requestQuery(url: string): string {
  const index = url.indexOf('?');
  return index < 0 ? '' : url.slice(index + 1);
}

/** A parsed object loses duplicate keys. Invalid UTF-8 bytes must fail before form decoding. */
export function decodeBody(body: unknown): string {
  if (typeof body === 'string') return body;
  if (!Buffer.isBuffer(body)) throw new OAuthError('invalid_request');
  try { return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(body); }
  catch { throw new OAuthError('invalid_request'); }
}
