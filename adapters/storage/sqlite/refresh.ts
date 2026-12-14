import type { CredentialRedemptionResult, GrantKey, RefreshTokenRecord, ManagedRefreshTokenStore, RotateRefreshTokenInput } from 'oauth20-provider/storage';
import type { OperationContext } from 'oauth20-provider/storage';
import { copyRecord, hasRefreshRotationBinding, isLive, isValidRefresh } from '../shared/validation.ts';
import { insertAccess, insertRefresh, isRevoked, parseRecord, revoke } from './records.ts';
import { SQLITE_QUERIES } from './queries.ts';
import type { SqliteConnection, SqliteDatabase } from './types.ts';

export interface RefreshRepository extends Pick<ManagedRefreshTokenStore, 'findRefreshToken' | 'findActiveRefreshToken' | 'rotateRefreshToken' | 'revokeGrant'> {}

export function createRefreshRepository(connection: SqliteConnection): RefreshRepository {
  async function findActiveRefreshToken(hash: string, operation?: OperationContext): Promise<RefreshTokenRecord | null> {
    await connection.init(operation);
    const row = connection.database().prepare(SQLITE_QUERIES.selectActiveRefresh).get(hash);
    operation?.throwIfAborted();
    return parseRecord<RefreshTokenRecord>(row);
  }
  async function findRefreshToken(hash: string, operation?: OperationContext): Promise<RefreshTokenRecord | null> {
    operation?.throwIfAborted();
    await connection.init(operation);
    const result = parseRecord<RefreshTokenRecord>(connection.database().prepare(SQLITE_QUERIES.selectRefresh).get(hash));
    operation?.throwIfAborted();
    return result;
  }
  async function rotateRefreshToken(input: RotateRefreshTokenInput, operation?: OperationContext): Promise<CredentialRedemptionResult> {
    operation?.throwIfAborted();
    await connection.init(operation);
    function rotate(database: SqliteDatabase): CredentialRedemptionResult {
      const now = connection.currentTime(input.now);
      const row = database.prepare(SQLITE_QUERIES.selectRefreshState).get(input.tokenHash);
      const old = parseRecord<RefreshTokenRecord>(row);
      const access = copyRecord(input.accessToken);
      const next = copyRecord(input.refreshToken);
      // Bindings are checked before replay so a mismatched request cannot revoke a family.
      if (!row || !old || !hasRefreshRotationBinding(old, next, access, input.version)) return 'invalid';
      if (row.consumed === 1) { revoke(database, old, now); return 'reused'; }
      if (isRevoked(database, old) || !isValidRefresh(old, now) || !isValidRefresh(next, now)
        || !isLive(access, now) || next.issuedAt < old.issuedAt || access.issuedAt < old.issuedAt) return 'invalid';
      insertAccess(database, access);
      insertRefresh(database, next);
      database.prepare(SQLITE_QUERIES.consumeRefresh).run(input.tokenHash);
      return 'issued';
    }
    return connection.atomic(rotate, operation);
  }
  async function revokeGrant(grant: GrantKey, operation?: OperationContext): Promise<void> {
    operation?.throwIfAborted();
    await connection.init(operation);
    function revokeCurrentGrant(database: SqliteDatabase): void { revoke(database, grant, connection.currentTime()); }
    connection.atomic(revokeCurrentGrant, operation);
  }
  return { findRefreshToken, findActiveRefreshToken, rotateRefreshToken, revokeGrant };
}
