import { OAuthError } from '../errors.ts';
import type { AuthorizationTransaction, HttpResponse, RequestContext } from '../types.ts';
import type { AuthorizationDependencies } from './contracts.ts';
import { validateCurrentAuthorizationClient } from './clients.ts';
import { authorizationFailure, authorizationTarget } from './redirect.ts';
import { issueAuthorizationCode } from './issue-code.ts';
import { isActiveConsent, consentKey } from './consent-validation.ts';

/** Expiry and revocation are reread after client I/O; the code's lifetime is capped at commit. */
export async function trySavedConsent(dependencies: AuthorizationDependencies,
  transaction: AuthorizationTransaction, context: RequestContext,
): Promise<HttpResponse | undefined> {
  const store = dependencies.consentStore;
  // A single-resource consent cannot authorize an additional API.
  if (!store || transaction.resources) return undefined;
  const key = consentKey(transaction);
  const previous = await store.findConsent(key);
  if (!isActiveConsent(previous, transaction, dependencies.helpers.now())) return undefined;
  // A changed registration must fail locally, never through its formerly trusted URI.
  try {
    await validateCurrentAuthorizationClient(dependencies, transaction, context);
  } catch (error) {
    return authorizationFailure(error);
  }
  if (!isActiveConsent(previous, transaction, dependencies.helpers.now())) return undefined;
  const current = await store.findConsent(key);
  if (!isActiveConsent(current, transaction, dependencies.helpers.now())) return undefined;
  const savedConsent = { ...current, scopes: [...current.scopes] };
  return issueAuthorizationCode(dependencies, { transaction, rememberConsent: false, savedConsent });
}

/** Denial consumes exactly the same server transaction without creating a credential. */
export async function denyConsent(dependencies: AuthorizationDependencies,
  transaction: AuthorizationTransaction,
): Promise<HttpResponse> {
  const consumed = await dependencies.store.completeAuthorizationTransaction({
    transactionHash: transaction.transactionHash, version: transaction.version, now: dependencies.helpers.now(),
  });
  return consumed ? authorizationFailure(new OAuthError('access_denied'), authorizationTarget(transaction))
    : authorizationFailure(new OAuthError('invalid_request'));
}
