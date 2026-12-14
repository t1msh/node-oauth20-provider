import { createExtensions } from '../extensions.ts';
import { randomUUID } from 'node:crypto';
import type { AccessTokenRecord, AuthorizationCodeRecord, AuthorizationTransaction, ConsentRecord,
  RefreshTokenRecord } from 'oauth20-provider/storage';
import { copyRecord, isLive } from '../validation.ts';
import { complete } from './authorization.ts';
import { Connection } from './connection.ts';
import { MAX_LIFETIME_MS } from './constants.ts';
import type { AtomicStore, Backend } from './contracts.ts';
import { exchangeCredential } from './exchange.ts';
import { active, lookup } from './lookup.ts';
import { consentId, entry, revocation, revokedId } from './records.ts';

/** OAuth state transitions shared by backends with atomic conditional writes. */
export function createAtomicStore(backend: Backend): AtomicStore {
  const db = new Connection(backend);
  return {
    ...createExtensions(db),
    init(operation) { return db.init(operation); },
    close(operation) { return db.close(operation); },
    async saveAccessToken(input, operation) {
      const record = copyRecord(input);
      if (!isLive(record, Date.now()) || record.expiresAt - record.issuedAt > MAX_LIFETIME_MS) {
        throw new Error('Access token outside its lifetime');
      }
      const result = await db.commit({
        conditions: [{ key: revokedId(record), expected: null }],
        inserts: [entry('access:' + record.tokenHash, record)], replacements: [], expiresAt: record.expiresAt,
      }, operation);
      if (result !== 'committed') throw new Error('Expired or revoked access token');
    },
    findAccessToken(hash, operation) {
      return active<AccessTokenRecord>(db, 'access:' + hash, operation);
    },
    async saveAuthorizationTransaction(input, operation) {
      const record = copyRecord(input);
      await db.commit({ conditions: [], inserts: [entry('transaction:' + record.transactionHash, record)],
        replacements: [] }, operation);
    },
    findAuthorizationTransaction(hash, operation) {
      return lookup<AuthorizationTransaction>(db, 'transaction:' + hash, operation, true);
    },
    completeAuthorizationTransaction(input, operation) { return complete(db, input, operation); },
    findAuthorizationCode(hash, operation) {
      return lookup<AuthorizationCodeRecord>(db, 'code:' + hash, operation);
    },
    redeemAuthorizationCode(input, operation) { return exchangeCredential(db, input, operation); },
    findRefreshToken(hash, operation) {
      return lookup<RefreshTokenRecord>(db, 'refresh:' + hash, operation);
    },
    findActiveRefreshToken(hash, operation) {
      return active<RefreshTokenRecord>(db, 'refresh:' + hash, operation);
    },
    rotateRefreshToken(input, operation) { return exchangeCredential(db, input, operation); },
    async revokeGrant(grant, operation) {
      await db.commit({ conditions: [], inserts: [], replacements: [revocation(grant)] }, operation);
    },
    findConsent(key, operation) { return lookup<ConsentRecord>(db, consentId(key), operation); },
    async saveConsent(input, operation) {
      const record = copyRecord({ ...input, version: randomUUID() });
      await db.commit({ conditions: [], inserts: [], replacements: [entry(consentId(record), record)] }, operation);
    },
  };
}
