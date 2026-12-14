import type { OperationContext } from 'oauth20-provider/storage';
import type { ExtensionStore, ManagedRefreshTokenStore, ConsentStore } from 'oauth20-provider/storage';

export type SqliteBinding = string | number | null;
export type SqliteRow = Record<string, unknown>;
export interface SqliteStatement {
  get(...bindings: SqliteBinding[]): SqliteRow | undefined | null;
  run(...bindings: SqliteBinding[]): unknown;
}
export interface SqliteDatabase {
  exec(sql: string): void;
  prepare(sql: string): SqliteStatement;
  close(): void;
}
export interface SqliteDatabaseModule {
  Database?: SqliteDatabaseConstructor;
  DatabaseSync?: SqliteDatabaseConstructor;
}
export interface SqliteDatabaseConstructor {
  new (filename: string, options?: Record<string, unknown>): SqliteDatabase;
}
export interface SqliteStoreOptions {
  readonly filename: string;
  /** Epoch milliseconds; defaults to Date.now. */
  readonly clock?: () => number;
  readonly busyTimeoutMs?: number;
}
export interface ValidatedSqliteOptions {
  readonly filename: string;
  readonly clock: () => number;
  readonly busyTimeoutMs: number;
}
export interface SqliteStore extends ManagedRefreshTokenStore, ConsentStore, ExtensionStore {
  /** Explicit maintenance retains replay markers while related credentials remain live. */
  pruneExpired(operation?: OperationContext): Promise<void>;
}
export interface SqliteTransaction<T> { (database: SqliteDatabase): T }
export interface SqliteConnection {
  init(operation?: OperationContext): Promise<void>;
  close(operation?: OperationContext): Promise<void>;
  database(): SqliteDatabase;
  atomic<T>(transaction: SqliteTransaction<T>, operation?: OperationContext): T;
  currentTime(input?: number): number;
}
