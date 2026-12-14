import type { OperationContext } from 'oauth20-provider/storage';
import { configureSqliteDatabase, loadSqliteConstructor, openSqliteDatabase } from './driver.ts';
import { sqliteOptions, validateCurrentTime } from './options.ts';
import { ensureSqliteSchema } from './schema.ts';
import type { SqliteConnection, SqliteDatabase, SqliteStoreOptions, SqliteTransaction } from './types.ts';

interface ConnectionState {
  database: SqliteDatabase | undefined;
  initialization: Promise<void> | undefined;
  closing: Promise<void> | undefined;
  closed: boolean;
}

/** Own the connection lifecycle and the single cross-process write transaction boundary. */
export function createSqliteConnection(input: SqliteStoreOptions): SqliteConnection {
  const options = sqliteOptions(input);
  const state: ConnectionState = { database: undefined, initialization: undefined, closing: undefined, closed: false };

  function database(): SqliteDatabase {
    if (state.closed || !state.database) throw new Error('SQLite store is closed or not initialized');
    return state.database;
  }

  function atomic<T>(transaction: SqliteTransaction<T>, operation?: OperationContext): T {
    operation?.throwIfAborted();
    const connection = database();
    connection.exec('BEGIN IMMEDIATE');
    try {
      // Native lock waiting blocks JS timers, so check the monotonic deadline after the lock.
      operation?.throwIfAborted();
      const result = transaction(connection);
      // A cancellation here must roll back every mutation, including consumption markers.
      operation?.throwIfAborted();
      connection.exec('COMMIT');
      return result;
    } catch (error) {
      try { connection.exec('ROLLBACK'); } catch { /* Preserve the original failure. */ }
      throw error;
    }
  }

  function currentTime(inputTime?: number): number {
    const now = validateCurrentTime(options.clock());
    return inputTime === undefined ? now : Math.max(validateCurrentTime(inputTime), now);
  }

  async function initializeDatabase(): Promise<void> {
    const Constructor = await loadSqliteConstructor();
    // Closing during driver loading must not create or reopen a database file.
    if (state.closed) throw new Error('SQLite store is closed');
    const opened = openSqliteDatabase(Constructor, options);
    state.database = opened;
    try {
      configureSqliteDatabase(opened, options.busyTimeoutMs);
      atomic(ensureSqliteSchema);
    } catch (error) {
      state.database = undefined;
      try { opened.close(); } catch { /* Preserve the initialization failure. */ }
      throw error;
    }
  }

  async function init(operation?: OperationContext): Promise<void> {
    operation?.throwIfAborted();
    if (state.closed) throw new Error('SQLite store is closed');
    state.initialization ??= initializeDatabase();
    // Shared initialization is not cancelled by one caller's shorter operation budget.
    const attempt = state.initialization;
    try { await attempt; }
    catch (error) {
      if (state.initialization === attempt) state.initialization = undefined;
      throw error;
    }
    operation?.throwIfAborted();
  }

  async function closeDatabase(): Promise<void> {
    try { if (state.initialization) await state.initialization; } catch { /* Close after failed init remains safe. */ }
    state.database?.close();
    state.database = undefined;
  }

  function close(operation?: OperationContext): Promise<void> {
    operation?.throwIfAborted();
    state.closed = true;
    state.closing ??= closeDatabase();
    return state.closing;
  }

  return { init, close, database, atomic, currentTime };
}
