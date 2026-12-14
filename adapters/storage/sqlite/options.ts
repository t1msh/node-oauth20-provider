import { resolve } from 'node:path';
import { DEFAULT_SQLITE_BUSY_TIMEOUT_MS, MAX_SQLITE_BUSY_TIMEOUT_MS, SQLITE_MEMORY_FILENAME } from './constants.ts';
import type { SqliteStoreOptions, ValidatedSqliteOptions } from './types.ts';

/** Reject invalid paths before opening any database or creating files. */
export function validateFilename(filename: string): string {
  if (typeof filename !== 'string' || !filename.length || filename.includes('\0')) {
    throw new TypeError('SQLite filename is required');
  }
  return filename === SQLITE_MEMORY_FILENAME ? filename : resolve(filename);
}

/** Bound native lock waiting; a large busy timeout also blocks this runtime's thread. */
export function validateBusyTimeout(value: number): number {
  if (!Number.isSafeInteger(value) || value < 0 || value > MAX_SQLITE_BUSY_TIMEOUT_MS) {
    throw new TypeError('Invalid SQLite busy timeout');
  }
  return value;
}

/** Validate the authoritative clock separately from caller-supplied request timestamps. */
export function validateCurrentTime(value: number): number {
  if (!Number.isSafeInteger(value) || value < 0) throw new TypeError('Invalid clock');
  return value;
}

export function sqliteOptions(options: SqliteStoreOptions): ValidatedSqliteOptions {
  return {
    filename: validateFilename(options.filename),
    busyTimeoutMs: validateBusyTimeout(options.busyTimeoutMs ?? DEFAULT_SQLITE_BUSY_TIMEOUT_MS),
    clock: options.clock ?? Date.now,
  };
}
