import type { AccessTokenRecord, AccessTokenStore } from 'oauth20-provider/storage';
import type { OperationContext } from 'oauth20-provider/storage';
import { copyRecord, isLive } from '../shared/validation.ts';
import { insertAccess, parseRecord } from './records.ts';
import { SQLITE_QUERIES } from './queries.ts';
import type { SqliteConnection, SqliteDatabase } from './types.ts';

export interface AccessTokenRepository extends Pick<AccessTokenStore, 'saveAccessToken' | 'findAccessToken'> {}

export function createAccessTokenRepository(connection: SqliteConnection): AccessTokenRepository {
  async function saveAccessToken(input: AccessTokenRecord, operation?: OperationContext): Promise<void> {
    operation?.throwIfAborted();
    const record = copyRecord(input);
    await connection.init(operation);
    function persist(database: SqliteDatabase): void {
      // Waiting for the SQLite write lock can consume the token's entire lifetime.
      if (!isLive(record, connection.currentTime())) throw new Error('Access token outside its lifetime');
      insertAccess(database, record);
    }
    connection.atomic(persist, operation);
  }
  async function findAccessToken(tokenHash: string, operation?: OperationContext): Promise<AccessTokenRecord | null> {
    operation?.throwIfAborted();
    await connection.init(operation);
    const row = connection.database().prepare(SQLITE_QUERIES.selectAccess).get(tokenHash);
    const record = parseRecord<AccessTokenRecord>(row);
    operation?.throwIfAborted();
    return record;
  }
  return { saveAccessToken, findAccessToken };
}
