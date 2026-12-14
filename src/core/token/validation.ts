import { OAuthError } from '../errors.ts';
import type { AccessTokenRecord, Client, RequestContext } from '../types.ts';
import { DEVICE_GRANT } from '../device/constants.ts';
import type { ServerConfiguration } from '../runtime/contracts.ts';

/** RFC 6749 token requests use POST, not query-driven credential exchange. */
export function validateTokenMethod(method: string): void {
  if (method !== 'POST') throw new OAuthError('invalid_request');
}
/** Missing grant_type is malformed, rather than an unknown grant. */
export function requireGrantType(parameters: URLSearchParams): string {
  const grant = parameters.get('grant_type');
  if (!grant) throw new OAuthError('invalid_request');
  return grant;
}
/** Disabled grant handlers must not be reachable through a crafted form. */
export function validateEnabledGrant(grant: string, flows: ServerConfiguration): void {
  if (grant === DEVICE_GRANT && flows.device) return;
  if (grant !== 'client_credentials' && !(grant === 'authorization_code' && flows.authorization)
    && !(grant === 'refresh_token' && flows.refresh)) throw new OAuthError('unsupported_grant_type');
}
/** A known client is still limited to its explicitly registered grant types. */
export function validateClientGrant(client: Client, grant: string): void {
  if (!client.grantTypes.includes(grant)) throw new OAuthError('unauthorized_client');
}
/** Requested access must stay inside the client's registered permissions. */
export function validateClientScopes(client: Client, scopes: readonly string[]): void {
  for (const scope of scopes) if (!client.scopes.includes(scope)) throw new OAuthError('invalid_scope');
}
/** A policy may narrow permissions but must never create new authority. */
export function validatePolicyScopes(requested: readonly string[], narrowed: readonly string[]): void {
  for (const scope of narrowed) if (!requested.includes(scope)) throw new TypeError('Policy widened scopes');
}
/** Repository lookup must return the same identifier and trusted tenant. */
export function validateClientIdentity(client: Client | null, id: string, context: RequestContext): asserts client is Client {
  if (!client || client.id !== id || client.tenantId !== context.tenantId) throw new OAuthError('invalid_client');
}
/** A token lookup must return precisely the requested hashed credential. */
export function requireAccessToken(record: AccessTokenRecord | null, tokenHash: string): asserts record is AccessTokenRecord {
  if (!record || record.tokenHash !== tokenHash) throw new OAuthError('invalid_token');
}
/** A token from another tenant must not authenticate this request. */
export function validateTokenTenant(record: AccessTokenRecord, context: RequestContext): void {
  if (record.tenantId !== context.tenantId) throw new OAuthError('invalid_token');
}
/** A credential is valid only for the resource to which it was issued. */
export function validateTokenResource(record: AccessTokenRecord, resource: string): void {
  if (record.resource !== resource) throw new OAuthError('invalid_token');
}
/** Check timestamps at use, independently of database cleanup. */
export function validateTokenLifetime(record: AccessTokenRecord, now: number): void {
  if (!Number.isSafeInteger(record.expiresAt) || !Number.isSafeInteger(record.issuedAt)
    || record.expiresAt <= now || record.issuedAt > now || record.expiresAt <= record.issuedAt) throw new OAuthError('invalid_token');
}
/** An authenticated token still needs every permission required by the resource. */
export function validateRequiredScopes(allowed: readonly string[], required: readonly string[]): void {
  for (const scope of required) if (!allowed.includes(scope)) throw new OAuthError('insufficient_scope');
}
