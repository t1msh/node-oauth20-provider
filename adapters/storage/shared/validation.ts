import type {
  AccessTokenRecord, AuthorizationCodeRecord, AuthorizationTransaction,
  ConsentRecord, GrantKey, RefreshTokenRecord,
} from 'oauth20-provider/storage';

export interface ScopedRecord { readonly scopes: readonly string[]; readonly resources?: readonly string[] }
export interface TimedRecord { readonly issuedAt: number; readonly expiresAt: number }
export type AuthorizationBinding = Pick<AccessTokenRecord, 'issuer' | 'clientId' | 'subjectId' | 'tenantId' | 'resource' | 'scopes'>;

/** Copy mutable scope arrays so a caller cannot change already-stored permissions. */
export function copyRecord<T extends ScopedRecord>(record: T): T {
  return Object.freeze({ ...record, scopes: Object.freeze([...record.scopes]),
    ...(record.resources ? { resources: Object.freeze([...record.resources]) } : {}) });
}

/** Credentials are usable from issuedAt inclusively to expiresAt exclusively. */
export function isLive(record: TimedRecord, now: number): boolean {
  return Number.isSafeInteger(now) && Number.isSafeInteger(record.issuedAt)
    && Number.isSafeInteger(record.expiresAt) && record.issuedAt <= now && now < record.expiresAt;
}

/** A child credential keeps the principal, tenant and audience; scopes may only narrow. */
export function hasAuthorizationBinding(record: AuthorizationBinding, parent: AuthorizationBinding): boolean {
  if (record.issuer !== parent.issuer || record.clientId !== parent.clientId || record.subjectId !== parent.subjectId
    || record.tenantId !== parent.tenantId || record.resource !== parent.resource) return false;
  for (const scope of record.scopes) if (!parent.scopes.includes(scope)) return false;
  return true;
}

/** Rotation preserves refresh authority even when the newly issued access scope narrows. */
export function hasEqualScopes(left: readonly string[], right: readonly string[]): boolean {
  for (const scope of left) if (!right.includes(scope)) return false;
  for (const scope of right) if (!left.includes(scope)) return false;
  return true;
}

/** Namespace grant revocation by tenant and client, not by grantId alone. */
export function grantKey(record: GrantKey): string {
  const key = [record.tenantId ?? null, record.clientId, record.grantId];
  if (record.issuer !== undefined) key.push(record.issuer);
  return JSON.stringify(key);
}

/** Remembered consent belongs to one user/client/tenant/resource combination. */
export function consentKey(record: Pick<ConsentRecord, 'issuer' | 'subjectId' | 'clientId' | 'tenantId' | 'resource'>): string {
  const key = [record.tenantId ?? null, record.subjectId, record.clientId, record.resource];
  if (record.issuer !== undefined) key.push(record.issuer);
  return JSON.stringify(key);
}

/** A single access token may target any one previously approved audience. */
export function hasAccessBinding(access: AccessTokenRecord, grant: AuthorizationBinding & { resources?: readonly string[] }): boolean {
  return (grant.resources ?? [grant.resource]).includes(access.resource)
    && hasAuthorizationBinding(access, { ...grant, resource: access.resource });
}

function sameResources(a: { resource: string; resources?: readonly string[] },
  b: { resource: string; resources?: readonly string[] }): boolean {
  return a.resource === b.resource && hasEqualScopes(a.resources ?? [a.resource], b.resources ?? [b.resource]);
}

/** Completion must keep all values shown at consent, including redirect and PKCE. */
export function canCompleteWithCode(code: AuthorizationCodeRecord, transaction: AuthorizationTransaction, now: number): boolean {
  return sameResources(code, transaction) && code.dpopJkt === transaction.dpopJkt
    && hasAuthorizationBinding(code, transaction) && code.redirectUri === transaction.redirectUri
    && code.codeChallenge === transaction.codeChallenge && code.issuedAt >= transaction.issuedAt && isLive(code, now);
}

/** Bind access issuance before checking replay, so invalid proofs cannot revoke another grant. */
export function hasCodeRedemptionBinding(code: AuthorizationCodeRecord, token: AccessTokenRecord, version: string): boolean {
  return code.version === version && (code.dpopJkt === undefined || code.dpopJkt === token.dpopJkt)
    && hasAccessBinding(token, code) && token.grantId === code.grantId;
}

/** Initial refresh and access credentials must describe exactly the same authority. */
export function hasInitialRefreshBinding(refresh: RefreshTokenRecord, token: AccessTokenRecord,
  grant: { resource: string; resources?: readonly string[] }): boolean {
  return sameResources(refresh, grant) && hasAccessBinding(token, refresh)
    && (!refresh.dpopJkt || refresh.dpopJkt === token.dpopJkt) && refresh.grantId === token.grantId
    && hasEqualScopes(refresh.scopes, token.scopes);
}

/** A refresh successor cannot change immutable family bindings or the absolute deadline. */
export function hasRefreshRotationBinding(old: RefreshTokenRecord, next: RefreshTokenRecord,
  access: AccessTokenRecord, version: string): boolean {
  return old.version === version && sameResources(next, old)
    && (old.dpopJkt === undefined || (access.dpopJkt === old.dpopJkt && next.dpopJkt === old.dpopJkt))
    && (next.dpopJkt === undefined || next.dpopJkt === access.dpopJkt)
    && hasAccessBinding(access, old) && access.grantId === old.grantId
    && hasAuthorizationBinding(next, old) && next.grantId === old.grantId
    && hasEqualScopes(next.scopes, old.scopes) && next.familyExpiresAt === old.familyExpiresAt;
}

/** Persist only a live user-bound refresh record with a finite family deadline. */
export function isValidRefresh(record: RefreshTokenRecord, now: number): boolean {
  return typeof record.subjectId === 'string' && record.subjectId.length > 0
    && typeof record.version === 'string' && record.version.length > 0
    && isLive(record, now) && Number.isSafeInteger(record.familyExpiresAt)
    && record.expiresAt <= record.familyExpiresAt && record.familyExpiresAt > now;
}
