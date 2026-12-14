import type { AccessTokenRecord, ExtensionStore, RefreshTokenRecord } from 'oauth20-provider/storage';
import { createExtensions } from '../shared/extensions.ts';
import { Connection } from '../shared/atomic/connection.ts';
import type { Backend, Entry } from '../shared/atomic/contracts.ts';
import { grantKey } from '../shared/validation.ts';
import { decode } from '../shared/atomic/records.ts';
import { assertMemoryStoreOpen } from './state.ts';
import type { MemoryStoreState } from './types.ts';

/** Use the same token maps as code exchange and rotation. No await inside a commit. */
export function memoryExtensions(state: MemoryStoreState): ExtensionStore {
  function read(key: string): string | null {
    if (key.startsWith('access:')) return state.tokens.has(key.slice(7)) ? '1' : null;
    if (key.startsWith('refresh:')) return state.refreshTokens.has(key.slice(8)) ? '1' : null;
    return state.extensions.get(key)?.value ?? null;
  }
  function prepareWrite(item: Entry): () => void {
    if (item.key.startsWith('access:')) {
      const { record } = decode<AccessTokenRecord>(item.value);
      if (state.revokedGrants.has(grantKey(record))) throw new Error('Revoked grant');
      return function issue() { state.tokens.set(record.tokenHash, record); };
    }
    if (item.key.startsWith('refresh:')) {
      const { record } = decode<RefreshTokenRecord>(item.value);
      return function issue() { state.refreshTokens.set(record.tokenHash, { record, consumed: false }); };
    }
    return function save() { state.extensions.set(item.key, item); };
  }
  const backend: Backend = {
    async initialize() { assertMemoryStoreOpen(state); },
    async read(keys) { assertMemoryStoreOpen(state); return keys.map(read); },
    async commit(change, operation) {
      assertMemoryStoreOpen(state);
      for (const { key, expected } of change.conditions) {
        if (read(key) !== expected) return 'conflict';
      }
      for (const item of change.inserts) if (read(item.key) !== null) throw new Error('Credential collision');
      const writes = [...change.inserts, ...change.replacements].map(prepareWrite);
      operation?.throwIfAborted();
      for (const write of writes) write();
      return 'committed';
    },
  };
  return createExtensions(new Connection(backend));
}
