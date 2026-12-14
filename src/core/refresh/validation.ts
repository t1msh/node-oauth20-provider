import { DEVICE_GRANT } from '../device/constants.ts';
import { OAuthError } from '../errors.ts';
import type { Client, PolicyInput, RefreshTokenRecord, RequestContext } from '../types.ts';
import { INITIAL_REFRESH_GRANT_TYPE, REFRESH_GRANT_TYPE } from './constants.ts';

/** Initial refresh issuance is opt-in for code and device grants. */
export function canIssueInitialRefresh(input: PolicyInput): boolean {
  return (input.grantType === INITIAL_REFRESH_GRANT_TYPE || input.grantType === DEVICE_GRANT) && input.client.grantTypes.includes(REFRESH_GRANT_TYPE);
}

/** Missing credentials fail before lookup, without consuming another family. */
export function requireRefreshToken(params: URLSearchParams): string {
  const raw = params.get('refresh_token');
  if (!raw) throw new OAuthError('invalid_request');
  return raw;
}

/** Verify ownership and record structure before allowing replay-triggered revocation. */
export function validateRefreshBindings(record: RefreshTokenRecord | null, tokenHash: string,
  client: Client, context: RequestContext, now: number, issuer?: string,
): asserts record is RefreshTokenRecord {
  if (!record || record.issuer !== issuer || record.tokenHash !== tokenHash || record.clientId !== client.id
    || record.tenantId !== context.tenantId || !record.subjectId || !record.grantId
    || !Number.isSafeInteger(record.issuedAt) || !Number.isSafeInteger(record.expiresAt)
    || !Number.isSafeInteger(record.familyExpiresAt) || record.issuedAt > now
    || record.expiresAt <= record.issuedAt || record.expiresAt > record.familyExpiresAt) throw new OAuthError('invalid_grant');
  // Actual expiry belongs to the atomic store decision: expired consumed tokens
  // must still be able to revoke their live descendants on valid replay.
}

/** Requested access cannot exceed either stored authority or current registration. */
export function validateRefreshScopes(requested: readonly string[], original: readonly string[], client: Client): void {
  for (const scope of requested) {
    if (!original.includes(scope) || !client.scopes.includes(scope)) throw new OAuthError('invalid_scope');
  }
}

/** A hook can reduce access but cannot change the original refresh authority. */
export function validateNarrowedRefreshScopes(narrowed: readonly string[], allowed: readonly string[]): void {
  for (const scope of narrowed) if (!allowed.includes(scope)) throw new TypeError('Policy widened scopes');
}
