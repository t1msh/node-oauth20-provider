import { randomBytes, timingSafeEqual } from 'node:crypto';
import { RANDOM_TOKEN_BYTES } from '../constants.ts';
import { MILLISECONDS_PER_SECOND } from './constants.ts';
import type { ExpiringAuthorizationRecord } from './contracts.ts';

/** Credentials are generated independently from request data. */
export function generateAuthorizationSecret(): string {
  return randomBytes(RANDOM_TOKEN_BYTES).toString('base64url');
}

/** Equal-length digest comparison avoids content-dependent string comparison. */
export function equalAuthorizationSecret(left: string, right: string): boolean {
  const first = Buffer.from(left, 'utf8');
  const second = Buffer.from(right, 'utf8');
  return first.length === second.length && timingSafeEqual(first, second);
}

/** Reject clock/TTL overflow before it can be persisted. */
export function authorizationExpiry(issuedAt: number, ttl: number): number {
  const expiresAt = issuedAt + ttl * MILLISECONDS_PER_SECOND;
  if (!Number.isSafeInteger(expiresAt)) throw new TypeError('Invalid expiry');
  return expiresAt;
}

/** Exact expiry is invalid, independently from database cleanup. */
export function hasActiveAuthorizationLifetime(record: ExpiringAuthorizationRecord, now: number): boolean {
  return Number.isSafeInteger(record.issuedAt) && Number.isSafeInteger(record.expiresAt)
    && record.issuedAt <= now && record.expiresAt > now && record.expiresAt > record.issuedAt;
}
