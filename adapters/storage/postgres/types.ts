import type { OperationContext } from 'oauth20-provider/storage';
import type { AtomicStore } from '../shared/atomic/contracts.ts';

/** Structural subset of pg.Pool. The application owns the pool and its configuration. */
export interface PostgresPool {
  connect(): Promise<PostgresClient>;
}
export interface PostgresClient {
  query(text: string, values?: unknown[]): Promise<{ rows: Record<string, unknown>[] }>;
  release(destroy?: boolean): void;
}
export interface PostgresStoreOptions {
  readonly pool: PostgresPool;
  /** Set false after applying POSTGRES_SCHEMA separately with a migration role. */
  readonly initializeSchema?: boolean;
}
export interface PostgresStore extends AtomicStore {
  pruneExpired(operation?: OperationContext): Promise<void>;
}
