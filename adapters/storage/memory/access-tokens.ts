import type { AccessTokenRecord, AccessTokenStore } from 'oauth20-provider/storage';
import type { OperationContext } from 'oauth20-provider/storage';
import { assertMemoryStoreOpen } from './state.ts';
import type { MemoryStoreState } from './types.ts';
import { copyRecord, grantKey } from '../shared/validation.ts';

export interface MemoryAccessTokenRepository extends Pick<AccessTokenStore, 'saveAccessToken' | 'findAccessToken'> {}

export function createMemoryAccessTokenRepository(state: MemoryStoreState): MemoryAccessTokenRepository {
  async function saveAccessToken(record: AccessTokenRecord, operation?: OperationContext): Promise<void> {
    operation?.throwIfAborted();
    assertMemoryStoreOpen(state);
    if (state.tokens.has(record.tokenHash)) throw new Error('Token collision');
    const saved = copyRecord(record);
    operation?.throwIfAborted();
    state.tokens.set(record.tokenHash, saved);
  }

  async function findAccessToken(hash: string, operation?: OperationContext): Promise<AccessTokenRecord | null> {
    operation?.throwIfAborted();
    assertMemoryStoreOpen(state);
    const record = state.tokens.get(hash);
    const result = record && !state.revokedGrants.has(grantKey(record)) ? copyRecord(record) : null;
    operation?.throwIfAborted();
    return result;
  }

  return { saveAccessToken, findAccessToken };
}
