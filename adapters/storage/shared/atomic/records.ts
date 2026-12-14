import type { ConsentKey, GrantKey, RefreshTokenRecord } from 'oauth20-provider/storage';
import { hash } from '../../../../src/core/crypto.ts';
import { consentKey, copyRecord, grantKey } from '../validation.ts';
import type { ScopedRecord, TimedRecord } from '../validation.ts';
import { MAX_LIFETIME_MS, REVOCATION_RETENTION_MS } from './constants.ts';
import type { Entry } from './contracts.ts';

export function consentId(key: ConsentKey): string { return 'consent:' + hash(consentKey(key)); }
export function revokedId(key: GrantKey): string { return 'revoked:' + hash(grantKey(key)); }
export function revocation(key: GrantKey): Entry {
  return { key: revokedId(key), value: '1', retainUntil: Date.now() + REVOCATION_RETENTION_MS };
}

export interface Stored<T> { readonly record: T; readonly consumed: boolean }

export function entry(key: string, record: { readonly expiresAt: number }, consumed = false,
  retainUntil = record.expiresAt): Entry {
  if (!Number.isSafeInteger(retainUntil) || retainUntil <= 0) throw new RangeError('Invalid retention deadline');
  return { key, value: JSON.stringify({ record, consumed }), retainUntil };
}

export function decode<T extends ScopedRecord>(value: string): Stored<T> {
  const { record, consumed } = JSON.parse(value) as Stored<T>;
  if (typeof consumed !== 'boolean') throw new TypeError('Invalid credential state');
  return { record: copyRecord(record), consumed };
}

/** Keep spent credentials until even a last-minute rotation's access token has expired. */
export function replayDeadline(access: TimedRecord, refresh?: RefreshTokenRecord): number {
  return refresh ? Math.max(access.expiresAt, refresh.familyExpiresAt + MAX_LIFETIME_MS) : access.expiresAt;
}
