import { memoryExtensions } from './extensions.ts';
import type { ExtensionStore, ManagedRefreshTokenStore } from 'oauth20-provider/storage';
import { createMemoryState } from './state.ts';
import { createMemoryLifecycle } from './lifecycle.ts';
import { createMemoryAccessTokenRepository } from './access-tokens.ts';
import { createMemoryAuthorizationRepository } from './authorization.ts';
import { createMemoryRefreshRepository } from './refresh.ts';

/** Isolated process-local store for tests and examples; not durable storage. */
export function createMemoryStore(): ManagedRefreshTokenStore & ExtensionStore {
  const state = createMemoryState();
  return {
    ...memoryExtensions(state),
    ...createMemoryLifecycle(state),
    ...createMemoryAccessTokenRepository(state),
    ...createMemoryAuthorizationRepository(state),
    ...createMemoryRefreshRepository(state),
  };
}
