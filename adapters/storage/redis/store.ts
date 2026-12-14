import { createAtomicStore } from '../shared/atomic/store.ts';
import { createRedisBackend } from './backend.ts';
import type { RedisStore, RedisStoreOptions } from './types.ts';

export type { RedisClient, RedisStore, RedisStoreOptions } from './types.ts';

export function createRedisStore(options: RedisStoreOptions): RedisStore {
  return createAtomicStore(createRedisBackend(options));
}
