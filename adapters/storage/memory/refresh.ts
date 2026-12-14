import type { CredentialRedemptionResult, GrantKey, RefreshTokenRecord, ManagedRefreshTokenStore, RotateRefreshTokenInput } from 'oauth20-provider/storage';
import type { OperationContext } from 'oauth20-provider/storage';
import { assertMemoryStoreOpen } from './state.ts';
import type { MemoryStoreState } from './types.ts';
import { copyRecord, grantKey, hasRefreshRotationBinding } from '../shared/validation.ts';
import { hasRefreshRotationTime } from './validation.ts';

export interface MemoryRefreshRepository extends Pick<ManagedRefreshTokenStore, 'findRefreshToken' | 'findActiveRefreshToken' | 'rotateRefreshToken' | 'revokeGrant'> {}

export function createMemoryRefreshRepository(state: MemoryStoreState): MemoryRefreshRepository {
  async function findActiveRefreshToken(hash: string, operation?: OperationContext): Promise<RefreshTokenRecord | null> {
    operation?.throwIfAborted();
    assertMemoryStoreOpen(state);
    const found = state.refreshTokens.get(hash);
    if (!found || found.consumed || state.revokedGrants.has(grantKey(found.record))) return null;
    return copyRecord(found.record);
  }
  async function findRefreshToken(hash: string, operation?: OperationContext): Promise<RefreshTokenRecord | null> {
    operation?.throwIfAborted();
    assertMemoryStoreOpen(state);
    const found = state.refreshTokens.get(hash);
    const result = found ? copyRecord(found.record) : null;
    operation?.throwIfAborted();
    return result;
  }

  async function rotateRefreshToken(input: RotateRefreshTokenInput, operation?: OperationContext): Promise<CredentialRedemptionResult> {
    operation?.throwIfAborted();
    assertMemoryStoreOpen(state);
    const previous = state.refreshTokens.get(input.tokenHash);
    const successor = copyRecord(input.refreshToken);
    const access = copyRecord(input.accessToken);
    // Rotation keeps family identity, original refresh scopes and the absolute deadline.
    if (!previous || !Number.isSafeInteger(input.now)
      || !hasRefreshRotationBinding(previous.record, successor, access, input.version)) return 'invalid';
    // Reuse commits revocation without issuing either successor credential.
    if (previous.consumed) {
      const key = grantKey(previous.record);
      operation?.throwIfAborted();
      state.revokedGrants.add(key);
      return 'reused';
    }
    // An explicitly revoked grant cannot rotate even if the individual record is live.
    if (state.revokedGrants.has(grantKey(previous.record))) return 'invalid';
    if (!hasRefreshRotationTime(previous.record, successor, access, input.now)) return 'invalid';
    // Resolve both unique keys before consuming the previous credential.
    if (state.tokens.has(access.tokenHash)) throw new Error('Token collision');
    if (state.refreshTokens.has(successor.tokenHash)) throw new Error('Refresh token collision');
    operation?.throwIfAborted();
    state.tokens.set(access.tokenHash, access);
    state.refreshTokens.set(successor.tokenHash, { record: successor, consumed: false });
    previous.consumed = true;
    return 'issued';
  }

  async function revokeGrant(grant: GrantKey, operation?: OperationContext): Promise<void> {
    operation?.throwIfAborted();
    assertMemoryStoreOpen(state);
    const key = grantKey(grant);
    operation?.throwIfAborted();
    state.revokedGrants.add(key);
  }

  return { findRefreshToken, findActiveRefreshToken, rotateRefreshToken, revokeGrant };
}
