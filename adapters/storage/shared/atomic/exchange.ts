import type {
  AccessTokenRecord, AuthorizationCodeRecord, CredentialRedemptionResult, OperationContext,
  RedeemAuthorizationCodeInput, RefreshTokenRecord, RotateRefreshTokenInput,
} from 'oauth20-provider/storage';
import {
  copyRecord, hasCodeRedemptionBinding, hasInitialRefreshBinding, hasRefreshRotationBinding, isLive, isValidRefresh,
} from '../validation.ts';
import type { Connection } from './connection.ts';
import { MAX_CONFLICTS, MAX_LIFETIME_MS } from './constants.ts';
import { decode, entry, replayDeadline, revocation, revokedId } from './records.ts';

interface Exchange {
  readonly key: string;
  readonly rotation: boolean;
  readonly version: string;
  readonly now: number;
  readonly access: AccessTokenRecord;
  readonly refresh: RefreshTokenRecord | undefined;
}

type Credential = AuthorizationCodeRecord | RefreshTokenRecord;

/** Never let a mismatched client, issuer, tenant or version revoke a family. */
function matches(source: Credential, exchange: Exchange): boolean {
  const { access, refresh, version } = exchange;
  if ('codeHash' in source) return !exchange.rotation && hasCodeRedemptionBinding(source, access, version)
    && (!refresh || hasInitialRefreshBinding(refresh, access, source));
  return exchange.rotation && !!refresh && hasRefreshRotationBinding(source, refresh, access, version);
}

/** Apply expiry only after replay detection. A spent parent can outlive its own TTL. */
function live(source: Credential, exchange: Exchange): boolean {
  const { access, refresh } = exchange;
  const now = Math.max(exchange.now, Date.now());
  if (!isLive(source, now) || !isLive(access, now) || access.issuedAt < source.issuedAt
    || access.expiresAt - access.issuedAt > MAX_LIFETIME_MS) return false;
  if ('familyExpiresAt' in source && !isValidRefresh(source, now)) return false;
  return !refresh || (isValidRefresh(refresh, now) && refresh.issuedAt >= source.issuedAt
    && refresh.familyExpiresAt - refresh.issuedAt <= MAX_LIFETIME_MS);
}

export async function exchangeCredential(db: Connection, input: RedeemAuthorizationCodeInput | RotateRefreshTokenInput,
  operation?: OperationContext): Promise<CredentialRedemptionResult> {
  const exchange: Exchange = {
    key: 'codeHash' in input ? 'code:' + input.codeHash : 'refresh:' + input.tokenHash,
    rotation: 'tokenHash' in input, version: input.version, now: input.now,
    access: copyRecord(input.accessToken), refresh: input.refreshToken && copyRecord(input.refreshToken),
  };
  const { key, access, refresh } = exchange;
  const revoked = revokedId(access);
  for (let attempt = 0; attempt < MAX_CONFLICTS; attempt++) {
    const [raw, marker] = await db.read([key, revoked], operation);
    if (!raw) return 'invalid';
    const { record, consumed } = decode<Credential>(raw);
    if (!matches(record, exchange)) return 'invalid';
    const source = { key, expected: raw };
    if (consumed) {
      // Only a confirmed conflict can be retried. Reuse must commit the revocation.
      if (marker !== null) return 'reused';
      const result = await db.commit({ conditions: [source], inserts: [], replacements: [revocation(record)] }, operation);
      if (result === 'committed') return 'reused';
      continue;
    }
    if (marker !== null || !live(record, exchange)) return 'invalid';
    const inserts = [entry('access:' + access.tokenHash, access)];
    if (refresh) inserts.push(entry('refresh:' + refresh.tokenHash, refresh));
    const outcome = await db.commit({
      conditions: [source, { key: revoked, expected: null }], inserts,
      replacements: [entry(key, record, true, Math.max(record.expiresAt, replayDeadline(access, refresh)))],
      expiresAt: Math.min(record.expiresAt, access.expiresAt, refresh?.expiresAt ?? Infinity),
    }, operation);
    if (outcome === 'committed') return 'issued';
    if (outcome === 'expired') return 'invalid';
  }
  throw new Error('Concurrent credential updates did not settle');
}
