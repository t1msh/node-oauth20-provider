import type { AccessTokenRecord, ExtensionStore, RefreshTokenRecord } from 'oauth20-provider/storage';
import { Connection } from '../shared/atomic/connection.ts';
import type { Backend, Entry } from '../shared/atomic/contracts.ts';
import { decode } from '../shared/atomic/records.ts';
import { createExtensions } from '../shared/extensions.ts';
import { insertAccess, insertRefresh, isRevoked } from './records.ts';
import type { SqliteConnection, SqliteDatabase } from './types.ts';

const SELECT = 'SELECT data FROM oauth_extensions WHERE id=?';
const UPSERT = `INSERT INTO oauth_extensions(id,data,retain_until) VALUES(?,?,?)
  ON CONFLICT(id) DO UPDATE SET data=excluded.data, retain_until=excluded.retain_until`;

function read(database: SqliteDatabase, key: string): string | null {
  const row = database.prepare(SELECT).get(key);
  return row ? String(row.data) : null;
}

function persist(database: SqliteDatabase, item: Entry): void {
  if (item.key.startsWith('access:')) {
    const access = decode<AccessTokenRecord>(item.value).record;
    if (isRevoked(database, access)) throw new Error('Revoked grant');
    insertAccess(database, access);
  } else if (item.key.startsWith('refresh:')) {
    insertRefresh(database, decode<RefreshTokenRecord>(item.value).record);
  } else database.prepare(UPSERT).run(item.key, item.value, item.retainUntil);
}

export function sqliteExtensions(connection: SqliteConnection): ExtensionStore {
  const backend: Backend = {
    initialize: connection.init,
    async read(keys) { return keys.map(key => read(connection.database(), key)); },
    async commit(change, operation) {
      return connection.atomic(function apply(database) {
        if (change.expiresAt !== undefined && connection.currentTime() >= change.expiresAt) return 'expired';
        for (const { key, expected } of change.conditions) {
          // Revocations live in the token tables and are checked inside persist.
          if (!key.startsWith('revoked:') && read(database, key) !== expected) return 'conflict';
        }
        for (const entry of [...change.inserts, ...change.replacements]) persist(database, entry);
        return 'committed';
      }, operation);
    },
  };
  return createExtensions(new Connection(backend));
}
