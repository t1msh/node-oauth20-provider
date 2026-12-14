import { hash } from '../crypto.ts';
import { acceptsAccessScheme } from '../dpop/configuration.ts';
import { isDigest } from '../dpop/signature.ts';
import { scopes } from '../internal.ts';
import { permits } from '../resources.ts';
import type { RequestExecution } from '../runtime/contracts.ts';
import type { AccessTokenRecord, Client, RefreshTokenRecord } from '../types.ts';

type ActiveToken =
  | { readonly kind: 'access_token'; readonly record: AccessTokenRecord }
  | { readonly kind: 'refresh_token'; readonly record: RefreshTokenRecord };

/** All lookups enforce the same authority boundary, including tokens from shared databases. */
function activeRecord(record: AccessTokenRecord | null, digest: string, execution: RequestExecution): record is AccessTokenRecord {
  if (!record || record.tokenHash !== digest || record.tenantId !== execution.context.tenantId
    || record.issuer !== execution.configuration.issuer || typeof record.resource !== 'string' || !record.resource) return false;
  if (typeof record.clientId !== 'string' || !record.clientId || typeof record.grantId !== 'string' || !record.grantId) return false;
  if (record.subjectId !== undefined && (typeof record.subjectId !== 'string' || !record.subjectId)) return false;
  const now = execution.clock.now();
  return Number.isSafeInteger(record.issuedAt) && Number.isSafeInteger(record.expiresAt)
    && record.issuedAt >= 0 && record.issuedAt <= now && now < record.expiresAt;
}

/** A type hint changes only search order. Never use retained replay records as active refresh tokens. */
async function lookupToken(execution: RequestExecution, token: string, hint: string | null): Promise<ActiveToken | null> {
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
      || record.resources.some(value => typeof value !== 'string' || !value))) return null;
    return { kind: 'refresh_token', record: { ...record, scopes: scopes(record.scopes) } };
  }

  if (hint === 'refresh_token') return await refresh() ?? access();
  return await access() ?? refresh();
}

function audiences(found: ActiveToken): readonly string[] {
  if (found.kind === 'refresh_token' && found.record.resources) return found.record.resources;
  return [found.record.resource];
}

/** A positive response discloses the entire audience set, including all refresh targets. */
export async function lookupForIntrospection(execution: RequestExecution, client: Client, token: string,
  hint: string | null): Promise<ActiveToken | null> {
  const found = await lookupToken(execution, token, hint);
  if (!found) return null;
  const { configuration } = execution;
  if (!audiences(found).every(value => permits(configuration, client, value))) return null;
  const { dpopJkt } = found.record;
  if (dpopJkt !== undefined && (!configuration.dpop || !isDigest(dpopJkt))) return null;
  // An unbound refresh token can still be exchanged with a proof under a strict policy.
  if (found.kind === 'access_token' && !acceptsAccessScheme(configuration.dpop, dpopJkt !== undefined)) return null;
  return found;
}

/** The owner can close a grant after an API is removed, even if its first target changed. */
export async function lookupForRevocation(execution: RequestExecution, client: Client, token: string,
  hint: string | null): Promise<ActiveToken | null> {
  const found = await lookupToken(execution, token, hint);
  if (!found || found.record.clientId !== client.id) return null;
  // A different server sharing the store must not revoke a grant for unrelated APIs.
  return audiences(found).some(value => execution.configuration.resources.includes(value)) ? found : null;
}
