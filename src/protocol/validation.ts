import { OAuthError } from '../core/errors.ts';
import { FORM_CONTENT_TYPE_PATTERN, FORM_SPACE_PATTERN, MAX_FORM_BODY_BYTES, SCOPE_LIST_PATTERN } from './constants.ts';

/** Repeated header spellings and array values are ambiguous credentials. */
export function validateHeaderValue(matches: number, value: unknown): asserts value is string | undefined {
  if (matches > 1 || (value !== undefined && typeof value !== 'string')) throw new OAuthError('invalid_request');
}

/** Bound work before decoding an untrusted form body. */
export function validateFormSize(raw: string): void {
  if (typeof raw !== 'string' || Buffer.byteLength(raw, 'utf8') > MAX_FORM_BODY_BYTES) throw new OAuthError('invalid_request');
}

/** URLSearchParams is permissive; reject malformed percent encoding explicitly. */
export function validateFormEncoding(raw: string): void {
  try { decodeURIComponent(raw.replace(FORM_SPACE_PATTERN, ' ')); }
  catch { throw new OAuthError('invalid_request'); }
}

/** Duplicate parameters must be rejected before empty values are omitted. */
export function validateUniqueParameter(name: string, names: ReadonlySet<string>): void {
  if (names.has(name)) throw new OAuthError('invalid_request');
}

/** RFC 6749 scope-token syntax permits exactly one space between tokens. */
export function validateScopeList(value: string): void {
  if (!SCOPE_LIST_PATTERN.test(value)) throw new OAuthError('invalid_scope');
}

/** Only one UTF-8 form media type is accepted, including valid MIME quoting. */
export function validateFormContentType(value: string | undefined): void {
  if (!value || !FORM_CONTENT_TYPE_PATTERN.test(value)) throw new OAuthError('invalid_request');
}
