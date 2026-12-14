import type { OperationContext } from 'oauth20-provider/storage';
import { createAtomicStore } from '../shared/atomic/store.ts';
import { createPostgresBackend } from './backend.ts';
import { SQL } from './queries.ts';
import { transaction } from './transaction.ts';
import type { PostgresClient, PostgresStore, PostgresStoreOptions } from './types.ts';

export type { PostgresClient, PostgresPool, PostgresStore, PostgresStoreOptions } from './types.ts';
export { POSTGRES_SCHEMA } from './queries.ts';

export function createPostgresStore(options: PostgresStoreOptions): PostgresStore {
  const { pool } = options;
  if (typeof pool?.connect !== 'function') throw new TypeError('A PostgreSQL pool is required');
  const store = createAtomicStore(createPostgresBackend(options));
  async function pruneExpired(operation?: OperationContext): Promise<void> {
    await store.init(operation);
    async function prune(client: PostgresClient): Promise<void> { await client.query(SQL.prune); }
    await transaction(pool, prune, operation);
  }
  return { ...store, pruneExpired };
}
