import type { RefreshTokenStore } from 'oauth20-provider/storage';
import type { OperationContext } from 'oauth20-provider/storage';
import { assertMemoryStoreOpen } from './state.ts';
import type { MemoryStoreState } from './types.ts';

export interface MemoryLifecycle extends Pick<RefreshTokenStore, 'init' | 'close'> {}

export function createMemoryLifecycle(state: MemoryStoreState): MemoryLifecycle {
  async function init(operation?: OperationContext): Promise<void> {
    operation?.throwIfAborted();
    assertMemoryStoreOpen(state);
  }

  async function close(operation?: OperationContext): Promise<void> {
    operation?.throwIfAborted();
    state.closed = true;
    state.extensions.clear();
    state.tokens.clear();
    state.transactions.clear();
    state.codes.clear();
    state.refreshTokens.clear();
    state.revokedGrants.clear();
  }

  return { init, close };
}
