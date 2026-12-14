import type { AccessTokenRecord, AuthorizationCodeRecord, AuthorizationTransaction, RefreshTokenRecord } from 'oauth20-provider/storage';
import { isLive } from '../shared/validation.ts';
import type { ConsumableRecord } from './types.ts';

/** Consent can be completed once, with its immutable version and before its exact expiry. */
export function isPendingTransaction(entry: ConsumableRecord<AuthorizationTransaction> | undefined,
  version: string, now: number): entry is ConsumableRecord<AuthorizationTransaction> {
  return entry !== undefined && !entry.consumed && entry.record.version === version && isLive(entry.record, now);
}

/** A newly issued access credential cannot predate its authorizing code. */
export function hasCodeIssuanceTime(code: AuthorizationCodeRecord, access: AccessTokenRecord, now: number): boolean {
  return isLive(code, now) && isLive(access, now) && access.issuedAt >= code.issuedAt;
}

/** Initial refresh issuance must fit within its absolute family lifetime. */
export function hasInitialRefreshTime(code: AuthorizationCodeRecord, refresh: RefreshTokenRecord, now: number): boolean {
  return isLive(refresh, now) && Number.isSafeInteger(refresh.familyExpiresAt)
    && refresh.expiresAt <= refresh.familyExpiresAt && refresh.issuedAt >= code.issuedAt;
}

/** Rotation cannot revive an expired family or issue credentials before their predecessor. */
export function hasRefreshRotationTime(previous: RefreshTokenRecord, successor: RefreshTokenRecord,
  access: AccessTokenRecord, now: number): boolean {
  if (!isLive(previous, now) || now >= previous.familyExpiresAt) return false;
  if (!isLive(access, now) || !isLive(successor, now)) return false;
  if (successor.expiresAt > successor.familyExpiresAt) return false;
  if (successor.issuedAt < previous.issuedAt || access.issuedAt < previous.issuedAt) return false;
  return true;
}
