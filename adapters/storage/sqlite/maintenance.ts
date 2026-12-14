import type { OperationContext } from 'oauth20-provider/storage';
import { SQLITE_QUERIES } from './queries.ts';
import type { SqliteConnection, SqliteDatabase, SqliteStore } from './types.ts';

export function createMaintenanceRepository(connection: SqliteConnection): Pick<SqliteStore, 'pruneExpired'> {
  async function pruneExpired(operation?: OperationContext): Promise<void> {
    operation?.throwIfAborted();
    await connection.init(operation);
    function prune(database: SqliteDatabase): void {
      const now = connection.currentTime();
      database.prepare('DELETE FROM oauth_extensions WHERE retain_until<=?').run(now);
      database.prepare(SQLITE_QUERIES.deleteExpiredAccess).run(now);
      database.prepare(SQLITE_QUERIES.deleteExpiredTransactions).run(now);
      database.prepare(SQLITE_QUERIES.deleteExpiredConsents).run(now);
      // Keep consumed markers until no refresh family or linked access token can still be used.
      database.prepare(SQLITE_QUERIES.deleteRetiredRefresh).run(now);
      database.prepare(SQLITE_QUERIES.deleteRetiredCodes).run(now);
      database.prepare(SQLITE_QUERIES.deleteRetiredRevocations).run();
    }
    connection.atomic(prune, operation);
  }
  return { pruneExpired };
}
