import { randomBytes, randomUUID } from 'node:crypto';
import { RANDOM_TOKEN_BYTES } from '../constants.ts';
import { hash, scopes } from '../internal.ts';
import type { AccessTokenRecord, PolicyInput, RefreshTokenRecord } from '../types.ts';
import type { RefreshConfiguration, RefreshPair } from './contracts.ts';
import { MILLISECONDS_PER_SECOND } from './constants.ts';

/** Rotate a credential without extending its immutable absolute family deadline. */
export function createRefreshPair(configuration: RefreshConfiguration, input: PolicyInput,
  access: AccessTokenRecord, previous?: RefreshTokenRecord,
): RefreshPair {
  if (!input.subjectId) throw new TypeError('Refresh tokens require a resource owner');
  const familyExpiresAt = previous?.familyExpiresAt ?? access.issuedAt + configuration.familyTtl * MILLISECONDS_PER_SECOND;
  const expiresAt = Math.min(access.issuedAt + configuration.tokenTtl * MILLISECONDS_PER_SECOND, familyExpiresAt);
  if (!Number.isSafeInteger(familyExpiresAt) || !Number.isSafeInteger(expiresAt)) throw new TypeError('Invalid expiry');
  const token = randomBytes(RANDOM_TOKEN_BYTES).toString('base64url');
  const record: RefreshTokenRecord = Object.freeze({
    tokenHash: hash(token),
    ...(access.issuer === undefined ? {} : { issuer: access.issuer }),
    version: randomUUID(),
    grantId: access.grantId,
    clientId: input.client.id,
    subjectId: input.subjectId,
    ...(input.context.tenantId === undefined ? {} : { tenantId: input.context.tenantId }),
    // RFC 6749 §6 preserves successor refresh scope. Narrowing applies to access.
    scopes: scopes(previous?.scopes ?? input.scopes),
    resource: previous?.resource ?? input.resources?.[0] ?? input.resource,
    ...(input.resources ? { resources: Object.freeze([...input.resources]) } : {}),
    ...((previous?.dpopJkt || input.client.type === 'public') && access.dpopJkt ? { dpopJkt: access.dpopJkt } : {}),
    issuedAt: access.issuedAt,
    expiresAt,
    familyExpiresAt,
  });
  return { token, record };
}
