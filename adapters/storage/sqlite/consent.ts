import { randomUUID } from 'node:crypto';
import type { ConsentKey, ConsentRecord, ConsentStore } from 'oauth20-provider/storage';
import type { OperationContext } from 'oauth20-provider/storage';
import { consentKey, copyRecord } from '../shared/validation.ts';
import { parseRecord } from './records.ts';
import { SQLITE_QUERIES } from './queries.ts';
import type { SqliteConnection, SqliteDatabase } from './types.ts';

/** Existing unversioned rows keep a stable revision until their next write. */
export function readConsent(database: SqliteDatabase, key: ConsentKey): ConsentRecord | null {
  const record = parseRecord<ConsentRecord>(database.prepare(SQLITE_QUERIES.selectConsent).get(consentKey(key)));
  if (!record || record.version !== undefined) return record;
  return Object.freeze({ ...record, version: 'unversioned' });
}

export function createConsentRepository(connection: SqliteConnection): ConsentStore {
  async function findConsent(key: ConsentKey, operation?: OperationContext): Promise<ConsentRecord | null> {
    operation?.throwIfAborted();
    await connection.init(operation);
    const result = readConsent(connection.database(), key);
    operation?.throwIfAborted();
    return result;
  }
  async function saveConsent(input: ConsentRecord, operation?: OperationContext): Promise<void> {
    operation?.throwIfAborted();
    const record = copyRecord({ ...input, version: randomUUID() });
    await connection.init(operation);
    function persist(database: SqliteDatabase): void {
      database.prepare(SQLITE_QUERIES.upsertConsent).run(consentKey(record), record.expiresAt, JSON.stringify(record));
    }
    connection.atomic(persist, operation);
  }
  return { findConsent, saveConsent };
}
