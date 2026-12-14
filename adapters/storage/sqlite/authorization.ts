import type {
  AuthorizationCodeRecord, AuthorizationCodeStore, AuthorizationTransaction,
  CompleteAuthorizationTransactionInput, CredentialRedemptionResult, RedeemAuthorizationCodeInput,
} from 'oauth20-provider/storage';
import type { OperationContext } from 'oauth20-provider/storage';
import {
  canCompleteWithCode, copyRecord, grantKey, hasAuthorizationBinding, hasCodeRedemptionBinding,
  hasInitialRefreshBinding, isLive, isValidRefresh,
} from '../shared/validation.ts';
import { insertAccess, insertRefresh, isRevoked, parseRecord, revoke } from './records.ts';
import { SQLITE_QUERIES } from './queries.ts';
import { readConsent } from './consent.ts';
import type { SqliteConnection, SqliteDatabase } from './types.ts';

export interface AuthorizationRepository extends Pick<AuthorizationCodeStore,
  'saveAuthorizationTransaction' | 'findAuthorizationTransaction' | 'completeAuthorizationTransaction'
  | 'findAuthorizationCode' | 'redeemAuthorizationCode'> {}

export function createAuthorizationRepository(connection: SqliteConnection): AuthorizationRepository {
  async function saveAuthorizationTransaction(input: AuthorizationTransaction, operation?: OperationContext): Promise<void> {
    operation?.throwIfAborted();
    const record = copyRecord(input);
    await connection.init(operation);
    function persist(database: SqliteDatabase): void {
      database.prepare(SQLITE_QUERIES.insertTransaction).run(record.transactionHash, record.expiresAt, JSON.stringify(record));
    }
    connection.atomic(persist, operation);
  }
  async function findAuthorizationTransaction(hash: string, operation?: OperationContext): Promise<AuthorizationTransaction | null> {
    operation?.throwIfAborted();
    await connection.init(operation);
    const result = parseRecord<AuthorizationTransaction>(connection.database().prepare(SQLITE_QUERIES.selectPendingTransaction).get(hash));
    operation?.throwIfAborted();
    return result;
  }
  async function completeAuthorizationTransaction(input: CompleteAuthorizationTransactionInput, operation?: OperationContext): Promise<boolean> {
    operation?.throwIfAborted();
    await connection.init(operation);
    function complete(database: SqliteDatabase): boolean {
      const now = connection.currentTime(input.now);
      const row = database.prepare(SQLITE_QUERIES.selectTransactionState).get(input.transactionHash);
      const transaction = parseRecord<AuthorizationTransaction>(row);
      // Consent is single-use, versioned and live at the database write-lock boundary.
      if (!row || row.consumed !== 0 || !transaction || transaction.version !== input.version || !isLive(transaction, now)) return false;
      if (input.expectedConsentVersion !== undefined) {
        // A second connection can revoke or replace consent while this writer waits.
        const consent = readConsent(database, transaction);
        if (!consent || consent.version !== input.expectedConsentVersion || consent.revokedAt !== undefined
          || !Number.isSafeInteger(consent.expiresAt) || consent.expiresAt <= now
          || !hasAuthorizationBinding(transaction, consent)) return false;
      }
      if (input.code !== undefined) {
        const code = copyRecord(input.code);
        if (!canCompleteWithCode(code, transaction, now)) return false;
        database.prepare(SQLITE_QUERIES.insertCode).run(code.codeHash, grantKey(code), code.expiresAt, JSON.stringify(code));
      }
      database.prepare(SQLITE_QUERIES.consumeTransaction).run(input.transactionHash);
      return true;
    }
    return connection.atomic(complete, operation);
  }
  async function findAuthorizationCode(hash: string, operation?: OperationContext): Promise<AuthorizationCodeRecord | null> {
    operation?.throwIfAborted();
    await connection.init(operation);
    const result = parseRecord<AuthorizationCodeRecord>(connection.database().prepare(SQLITE_QUERIES.selectCode).get(hash));
    operation?.throwIfAborted();
    return result;
  }
  async function redeemAuthorizationCode(input: RedeemAuthorizationCodeInput, operation?: OperationContext): Promise<CredentialRedemptionResult> {
    operation?.throwIfAborted();
    await connection.init(operation);
    function redeem(database: SqliteDatabase): CredentialRedemptionResult {
      const now = connection.currentTime(input.now);
      const row = database.prepare(SQLITE_QUERIES.selectCodeState).get(input.codeHash);
      const code = parseRecord<AuthorizationCodeRecord>(row);
      const access = copyRecord(input.accessToken);
      if (!row || !code || !hasCodeRedemptionBinding(code, access, input.version)) return 'invalid';
      const refresh = input.refreshToken === undefined ? undefined : copyRecord(input.refreshToken);
      if (refresh && !hasInitialRefreshBinding(refresh, access, code)) return 'invalid';
      // Replay is a committed revocation, not an exception that would roll back the revoke.
      if (row.consumed === 1) { revoke(database, code, now); return 'reused'; }
      if (!isLive(code, now) || !isLive(access, now) || access.issuedAt < code.issuedAt || isRevoked(database, code)) return 'invalid';
      if (refresh && (!isValidRefresh(refresh, now) || refresh.issuedAt < code.issuedAt)) return 'invalid';
      insertAccess(database, access);
      if (refresh) insertRefresh(database, refresh);
      database.prepare(SQLITE_QUERIES.consumeCode).run(input.codeHash);
      return 'issued';
    }
    return connection.atomic(redeem, operation);
  }
  return { saveAuthorizationTransaction, findAuthorizationTransaction, completeAuthorizationTransaction,
    findAuthorizationCode, redeemAuthorizationCode };
}
