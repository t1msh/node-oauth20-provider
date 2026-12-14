import type { AuthorizationCodeRecord, AuthorizationCodeStore, AuthorizationTransaction, CompleteAuthorizationTransactionInput, CredentialRedemptionResult, RedeemAuthorizationCodeInput } from 'oauth20-provider/storage';
import type { OperationContext } from 'oauth20-provider/storage';
import { assertMemoryStoreOpen } from './state.ts';
import type { MemoryStoreState } from './types.ts';
import { canCompleteWithCode, copyRecord, grantKey, hasCodeRedemptionBinding, hasInitialRefreshBinding } from '../shared/validation.ts';
import { hasCodeIssuanceTime, hasInitialRefreshTime, isPendingTransaction } from './validation.ts';

export interface MemoryAuthorizationRepository extends Pick<AuthorizationCodeStore, 'saveAuthorizationTransaction' | 'findAuthorizationTransaction' | 'completeAuthorizationTransaction' | 'findAuthorizationCode' | 'redeemAuthorizationCode'> {}

export function createMemoryAuthorizationRepository(state: MemoryStoreState): MemoryAuthorizationRepository {
  async function saveAuthorizationTransaction(record: AuthorizationTransaction, operation?: OperationContext): Promise<void> {
    operation?.throwIfAborted();
    assertMemoryStoreOpen(state);
    if (state.transactions.has(record.transactionHash)) throw new Error('Transaction collision');
    const saved = copyRecord(record);
    operation?.throwIfAborted();
    state.transactions.set(record.transactionHash, { record: saved, consumed: false });
  }

  async function findAuthorizationTransaction(hash: string, operation?: OperationContext): Promise<AuthorizationTransaction | null> {
    operation?.throwIfAborted();
    assertMemoryStoreOpen(state);
    const transaction = state.transactions.get(hash);
    const result = transaction && !transaction.consumed ? copyRecord(transaction.record) : null;
    operation?.throwIfAborted();
    return result;
  }

  async function completeAuthorizationTransaction(input: CompleteAuthorizationTransactionInput, operation?: OperationContext): Promise<boolean> {
    operation?.throwIfAborted();
    assertMemoryStoreOpen(state);
    const transaction = state.transactions.get(input.transactionHash);
    // This adapter has no consent repository and cannot attest to a stored revision.
    if (input.expectedConsentVersion !== undefined) return false;
    if (!isPendingTransaction(transaction, input.version, input.now)) return false;
    const code = input.code === undefined ? undefined : copyRecord(input.code);
    if (code !== undefined) {
      if (!canCompleteWithCode(code, transaction.record, input.now)) return false;
      if (state.codes.has(code.codeHash)) throw new Error('Code collision');
    }
    operation?.throwIfAborted();
    // No asynchronous boundary from the final checks through all mutations.
    if (code !== undefined) state.codes.set(code.codeHash, { record: code, consumed: false });
    transaction.consumed = true;
    return true;
  }

  async function findAuthorizationCode(hash: string, operation?: OperationContext): Promise<AuthorizationCodeRecord | null> {
    operation?.throwIfAborted();
    assertMemoryStoreOpen(state);
    const code = state.codes.get(hash);
    // Keep immutable bindings after consumption for replay verification.
    const result = code ? copyRecord(code.record) : null;
    operation?.throwIfAborted();
    return result;
  }

  async function redeemAuthorizationCode(input: RedeemAuthorizationCodeInput, operation?: OperationContext): Promise<CredentialRedemptionResult> {
    operation?.throwIfAborted();
    assertMemoryStoreOpen(state);
    const code = state.codes.get(input.codeHash);
    const token = copyRecord(input.accessToken);
    // Verify proof bindings before replay; a mismatched request must not revoke a grant.
    if (!code || !Number.isSafeInteger(input.now)
      || !hasCodeRedemptionBinding(code.record, token, input.version)) return 'invalid';
    const refresh = input.refreshToken === undefined ? undefined : copyRecord(input.refreshToken);
    if (refresh && !hasInitialRefreshBinding(refresh, token, code.record)) return 'invalid';
    // Reuse commits revocation even after the original credential's expiry.
    if (code.consumed) {
      const key = grantKey(code.record);
      operation?.throwIfAborted();
      state.revokedGrants.add(key);
      return 'reused';
    }
    if (!hasCodeIssuanceTime(code.record, token, input.now)) return 'invalid';
    // Revocation applies to the complete tenant/client grant, including fresh access hashes.
    if (state.revokedGrants.has(grantKey(code.record))) return 'invalid';
    if (refresh && !hasInitialRefreshTime(code.record, refresh, input.now)) return 'invalid';
    // Check every unique key before consuming or saving any credential.
    if (state.tokens.has(token.tokenHash)) throw new Error('Token collision');
    if (refresh && state.refreshTokens.has(refresh.tokenHash)) throw new Error('Refresh token collision');
    operation?.throwIfAborted();
    // Consume and persist together. A failed check/collision leaves both untouched.
    state.tokens.set(token.tokenHash, token);
    if (refresh) state.refreshTokens.set(refresh.tokenHash, { record: refresh, consumed: false });
    code.consumed = true;
    return 'issued';
  }

  return {
    saveAuthorizationTransaction,
    findAuthorizationTransaction,
    completeAuthorizationTransaction,
    findAuthorizationCode,
    redeemAuthorizationCode,
  };
}
