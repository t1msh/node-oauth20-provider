import { createHash } from 'node:crypto';
import { OAuthError } from '../errors.ts';
import {
  PKCE_CHALLENGE_LENGTH, PKCE_VERIFIER_MAX_LENGTH, PKCE_VERIFIER_MIN_LENGTH, RANDOM_TOKEN_BYTES,
} from '../constants.ts';
import { BASE64URL_PATTERN, PKCE_METHOD, VERIFIER_PATTERN } from './constants.ts';
import { equalAuthorizationSecret } from './primitives.ts';

/** S256 challenges must encode exactly one SHA-256 digest, without padding aliases. */
export function isCanonicalCodeChallenge(value: string): boolean {
  return value.length === PKCE_CHALLENGE_LENGTH && BASE64URL_PATTERN.test(value)
    && Buffer.from(value, 'base64url').length === RANDOM_TOKEN_BYTES
    && Buffer.from(value, 'base64url').toString('base64url') === value;
}

/** Both public and confidential clients use mandatory S256; no plain downgrade. */
export function requireCodeChallenge(params: URLSearchParams): string {
  const challenge = params.get('code_challenge');
  if (params.get('code_challenge_method') !== PKCE_METHOD || !challenge || !isCanonicalCodeChallenge(challenge)) {
    throw new OAuthError('invalid_request');
  }
  return challenge;
}

/** RFC 7636 verifier syntax is checked before accessing a stored grant. */
export function validateCodeVerifier(verifier: string): void {
  if (verifier.length < PKCE_VERIFIER_MIN_LENGTH || verifier.length > PKCE_VERIFIER_MAX_LENGTH
    || !VERIFIER_PATTERN.test(verifier)) throw new OAuthError('invalid_grant');
}

/** Proof is verified before storage can revoke anything on replay. */
export function validateCodeProof(verifier: string, expectedChallenge: string): void {
  const actual = createHash('sha256').update(verifier, 'ascii').digest('base64url');
  if (!equalAuthorizationSecret(actual, expectedChallenge)) throw new OAuthError('invalid_grant');
}
