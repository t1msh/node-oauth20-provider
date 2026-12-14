import type { MemoryStoreState } from './types.ts';

export function createMemoryState(): MemoryStoreState {
  return {
    extensions: new Map(), tokens: new Map(), transactions: new Map(), codes: new Map(), refreshTokens: new Map(),
    revokedGrants: new Set(), closed: false,
  };
}

/** A closed adapter cannot accept further reads or writes. */
export function assertMemoryStoreOpen(state: MemoryStoreState): void {
  if (state.closed) throw new Error('Store is closed');
}
