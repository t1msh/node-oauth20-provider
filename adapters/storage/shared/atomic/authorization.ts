import type {
  AuthorizationCodeRecord, AuthorizationTransaction, CompleteAuthorizationTransactionInput,
  ConsentRecord, OperationContext,
} from 'oauth20-provider/storage';
import { canCompleteWithCode, copyRecord, hasAuthorizationBinding, isLive } from '../validation.ts';
import type { Connection } from './connection.ts';
import { MAX_CODE_MS } from './constants.ts';
import type { Condition, Entry } from './contracts.ts';
import { consentId, decode, entry } from './records.ts';

export async function complete(db: Connection, input: CompleteAuthorizationTransactionInput,
  operation?: OperationContext): Promise<boolean> {
  const { transactionHash, version, now, expectedConsentVersion } = input;
  const code = input.code && copyRecord(input.code);
  const key = 'transaction:' + transactionHash;
  const [raw] = await db.read([key], operation);
  if (!raw) return false;
  const { record, consumed } = decode<AuthorizationTransaction>(raw);
  const time = Math.max(now, Date.now());
  // A denial also consumes the pending transaction exactly once.
  if (consumed || record.version !== version || !isLive(record, time)) return false;
  const conditions: Condition[] = [{ key, expected: raw }];
  const inserts: Entry[] = [];
  let expiresAt = record.expiresAt;
  if (expectedConsentVersion !== undefined) {
    // Replacing or revoking consent between the read and commit invalidates approval.
    const consent = consentId(record);
    const [value] = await db.read([consent], operation);
    if (!value) return false;
    const saved = decode<ConsentRecord>(value).record;
    if (saved.version !== expectedConsentVersion || saved.revokedAt !== undefined
      || !Number.isSafeInteger(saved.expiresAt) || saved.expiresAt <= time
      || !hasAuthorizationBinding(record, saved)) return false;
    conditions.push({ key: consent, expected: value });
    expiresAt = Math.min(expiresAt, saved.expiresAt);
  }
  if (code) {
    if (!validCode(code, record, time)) return false;
    expiresAt = Math.min(expiresAt, code.expiresAt);
    inserts.push(entry('code:' + code.codeHash, code));
  }
  const outcome = await db.commit({ conditions, inserts, replacements: [entry(key, record, true)], expiresAt }, operation);
  return outcome === 'committed';
}

/** Bound the code lifetime by the same upper limit used for revocation retention. */
function validCode(code: AuthorizationCodeRecord, transaction: AuthorizationTransaction, now: number): boolean {
  return canCompleteWithCode(code, transaction, now) && code.expiresAt - code.issuedAt <= MAX_CODE_MS;
}
