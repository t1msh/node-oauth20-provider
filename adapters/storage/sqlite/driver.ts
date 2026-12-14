import { closeSync, openSync } from 'node:fs';
import { NEW_DATABASE_FILE_MODE, SQLITE_MEMORY_FILENAME } from './constants.ts';
import type { SqliteDatabase, SqliteDatabaseConstructor, SqliteDatabaseModule, ValidatedSqliteOptions } from './types.ts';

/** Use the runtime's native driver without requiring a driver in the OAuth core. */
export async function loadSqliteConstructor(): Promise<SqliteDatabaseConstructor> {
  const isBun = Boolean(process.versions.bun);
  const specifier: string = isBun ? 'bun:sqlite' : 'node:sqlite';
  const module = await import(specifier) as SqliteDatabaseModule;
  const Constructor = isBun ? module.Database : module.Database ?? module.DatabaseSync;
  if (!Constructor) throw new Error('The runtime has no supported SQLite driver');
  return Constructor;
}

export function openSqliteDatabase(Constructor: SqliteDatabaseConstructor, options: ValidatedSqliteOptions): SqliteDatabase {
  ensurePrivateDatabaseFile(options.filename);
  return new Constructor(options.filename, process.versions.bun ? { create: true, strict: true } : { timeout: options.busyTimeoutMs });
}

/** Create new files privately; existing user-file permissions are intentionally preserved. */
function ensurePrivateDatabaseFile(filename: string): void {
  if (filename === SQLITE_MEMORY_FILENAME) return;
  try { closeSync(openSync(filename, 'ax', NEW_DATABASE_FILE_MODE)); }
  catch (error) {
    if (!(error instanceof Error) || !('code' in error) || error.code !== 'EEXIST') throw error;
  }
}

export function configureSqliteDatabase(database: SqliteDatabase, busyTimeoutMs: number): void {
  database.exec(`PRAGMA busy_timeout=${busyTimeoutMs}`);
  database.exec('PRAGMA journal_mode=WAL');
  database.exec('PRAGMA synchronous=FULL');
  database.exec('PRAGMA foreign_keys=ON');
}
