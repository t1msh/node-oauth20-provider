import { hash } from '../crypto.ts';
import { scopes } from '../internal.ts';
import type { RequestExecution } from '../runtime/contracts.ts';
import type { AccessTokenRecord, RefreshTokenRecord } from '../types.ts';

type ActiveToken =
  | { readonly kind: 'access_token'; readonly record: AccessTokenRecord }
  | { readonly kind: 'refresh_token'; readonly record: RefreshTokenRecord };

/** All lookups enforce the same authority boundary, including tokens from shared databases. */
function activeRecord(record: AccessTokenRecord | null, digest: string, execution: RequestExecution): record is AccessTokenRecord {
  if (!record || record.tokenHash !== digest || record.tenantId !== execution.context.tenantId
    || record.issuer !== execution.configuration.issuer || !execution.configuration.resources.includes(record.resource)) return false;
  if (typeof record.clientId !== 'string' || !record.clientId || typeof record.grantId !== 'string' || !record.grantId) return false;
  if (record.subjectId !== undefined && (typeof record.subjectId !== 'string' || !record.subjectId)) return false;
  const now = execution.clock.now();
  return Number.isSafeInteger(record.issuedAt) && Number.isSafeInteger(record.expiresAt)
    && record.issuedAt >= 0 && record.issuedAt <= now && now < record.expiresAt;
}

/** A type hint changes only search order. Never use retained replay records as active refresh tokens. */
export async function lookupToken(execution: RequestExecution, token: string, hint: string | null): Promise<ActiveToken | null> {
  const digest = hash(token);
  const { options } = execution;

  async function access(): Promise<ActiveToken | null> {
    const record = await options.store.findAccessToken(digest);
    if (!activeRecord(record, digest, execution)) return null;
    return { kind: 'access_token', record: { ...record, scopes: scopes(record.scopes) } };
  }
  async function refresh(): Promise<ActiveToken | null> {
    if (!options.refresh) return null;
    if (!options.store.findActiveRefreshToken) throw new TypeError('Missing active refresh token lookup');
    const record = await options.store.findActiveRefreshToken(digest);
    if (!activeRecord(record, digest, execution) || !record.subjectId
      || !Number.isSafeInteger(record.familyExpiresAt) || record.expiresAt > record.familyExpiresAt) return null;
    if (record.resources !== undefined && (!Array.isArray(record.resources) || !record.resources.includes(record.resource)
      || record.resources.some(value => !execution.configuration.resources.includes(value)))) return null;
    return { kind: 'refresh_token', record: { ...record, scopes: scopes(record.scopes) } };
  }

  if (hint === 'refresh_token') return await refresh() ?? access();
  return await access() ?? refresh();
}
