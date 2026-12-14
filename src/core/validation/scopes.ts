import { SCOPE_TOKEN_PATTERN } from './constants.ts';

/** Reject malformed adapter/policy scopes rather than treating them as a client error. */
export function scopes(value: readonly string[]): readonly string[] {
  if (!Array.isArray(value)) throw new TypeError('Invalid scope configuration');
  for (const item of value) {
    if (typeof item !== 'string' || !SCOPE_TOKEN_PATTERN.test(item)) {
      throw new TypeError('Invalid scope configuration');
    }
  }
  return Object.freeze([...new Set(value)]);
}
