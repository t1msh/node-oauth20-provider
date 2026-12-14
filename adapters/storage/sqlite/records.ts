import type { AccessTokenRecord, GrantKey, RefreshTokenRecord } from 'oauth20-provider/storage';
import { copyRecord, grantKey } from '../shared/validation.ts';
import { SQLITE_QUERIES } from './queries.ts';
import type { SqliteDatabase, SqliteRow } from './types.ts';

/** Read a detached immutable record; the adapter never returns a live database object. */
export function parseRecord<T extends { readonly scopes: readonly string[] }>(row: SqliteRow | undefined | null): T | null {
  if (!row) return null;
  if (typeof row.data !== 'string') throw new Error('Invalid stored OAuth record');
  return copyRecord(JSON.parse(row.data) as T);
}
export function isRevoked(database: SqliteDatabase, record: GrantKey): boolean {
  return Boolean(database.prepare(SQLITE_QUERIES.selectRevocation).get(grantKey(record)));
}
export function revoke(database: SqliteDatabase, record: GrantKey, now: number): void {
  database.prepare(SQLITE_QUERIES.insertRevocation).run(grantKey(record), now);
}
export function insertAccess(database: SqliteDatabase, record: AccessTokenRecord): void {
  database.prepare(SQLITE_QUERIES.insertAccess).run(record.tokenHash, grantKey(record), record.expiresAt, JSON.stringify(record));
}
export function insertRefresh(database: SqliteDatabase, record: RefreshTokenRecord): void {
  database.prepare(SQLITE_QUERIES.insertRefresh)
    .run(record.tokenHash, grantKey(record), record.expiresAt, record.familyExpiresAt, JSON.stringify(record));
}
