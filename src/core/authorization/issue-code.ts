import { randomUUID } from 'node:crypto';
import { OAuthError } from '../errors.ts';
import { hash } from '../internal.ts';
import type { AuthorizationCodeRecord, ConsentRecord, HttpResponse } from '../types.ts';
import type { AuthorizationDependencies, IssueCodeParameters } from './contracts.ts';
import { authorizationExpiry, generateAuthorizationSecret, hasActiveAuthorizationLifetime } from './primitives.ts';
import { authorizationFailure, authorizationRedirect, authorizationTarget } from './redirect.ts';
import { consentKey, isActiveConsent } from './consent-validation.ts';

function codeRecord(dependencies: AuthorizationDependencies, parameters: IssueCodeParameters,
  rawCode: string,
): AuthorizationCodeRecord {
  const transaction = parameters.transaction;
  const issuedAt = dependencies.helpers.now();
  return Object.freeze({
    codeHash: hash(rawCode),
    ...(transaction.issuer === undefined ? {} : { issuer: transaction.issuer }),
    version: randomUUID(),
    grantId: randomUUID(),
    clientId: transaction.clientId,
    subjectId: transaction.subjectId,
    ...(transaction.tenantId === undefined ? {} : { tenantId: transaction.tenantId }),
    scopes: Object.freeze([...transaction.scopes]),
    resource: transaction.resource,
    ...(transaction.resources ? { resources: Object.freeze([...transaction.resources]) } : {}),
    ...(transaction.dpopJkt ? { dpopJkt: transaction.dpopJkt } : {}),
    redirectUri: transaction.redirectUri,
    codeChallenge: transaction.codeChallenge,
    issuedAt,
    expiresAt: Math.min(
      authorizationExpiry(issuedAt, dependencies.configuration.codeTtl),
      parameters.savedConsent?.expiresAt ?? Number.MAX_SAFE_INTEGER,
    ),
  });
}

function consentRecord(dependencies: AuthorizationDependencies, parameters: IssueCodeParameters): ConsentRecord {
  const transaction = parameters.transaction;
  return Object.freeze({
    ...(transaction.issuer === undefined ? {} : { issuer: transaction.issuer }),
    subjectId: transaction.subjectId,
    clientId: transaction.clientId,
    ...(transaction.tenantId === undefined ? {} : { tenantId: transaction.tenantId }),
    resource: transaction.resource,
    scopes: Object.freeze([...transaction.scopes]),
    expiresAt: authorizationExpiry(dependencies.helpers.now(), dependencies.configuration.consentTtl),
  });
}

/** A code is returned only after all persistence and its final expiry check succeed. */
function codeResponse(dependencies: AuthorizationDependencies, parameters: IssueCodeParameters,
  saved: AuthorizationCodeRecord, code: string,
): HttpResponse {
  if (!hasActiveAuthorizationLifetime(saved, dependencies.helpers.now())) {
    return authorizationFailure(new OAuthError('invalid_request'));
  }
  return authorizationRedirect(authorizationTarget(parameters.transaction), { code });
}

/** Only atomic transaction completion can make a newly generated code available. */
export async function issueAuthorizationCode(dependencies: AuthorizationDependencies,
  parameters: IssueCodeParameters,
): Promise<HttpResponse> {
  const code = generateAuthorizationSecret();
  const saved = codeRecord(dependencies, parameters, code);
  const consent = parameters.savedConsent;
  const shared = dependencies.configuration.sharedConsent;
  const committed = await dependencies.store.completeAuthorizationTransaction({
    transactionHash: parameters.transaction.transactionHash,
    version: parameters.transaction.version,
    now: dependencies.helpers.now(),
    code: saved,
    ...(shared && consent?.version !== undefined ? { expectedConsentVersion: consent.version } : {}),
  });
  if (!committed) return authorizationFailure(new OAuthError('invalid_request'));
  if (consent && dependencies.consentStore && (!shared || consent.version === undefined)) {
    // Independent repositories have no common lock. Revalidate before disclosing the code.
    const current = await dependencies.consentStore.findConsent(consentKey(parameters.transaction));
    if (!isActiveConsent(current, parameters.transaction, dependencies.helpers.now())
      || current.version !== consent.version || current.expiresAt !== consent.expiresAt) {
      return authorizationFailure(new OAuthError('invalid_request'));
    }
  }
  if (parameters.rememberConsent && !parameters.transaction.resources && dependencies.consentStore) {
    try {
      await dependencies.consentStore.saveConsent(consentRecord(dependencies, parameters));
      return codeResponse(dependencies, parameters, saved, code);
    } catch (error) {
      // After consent persistence begins, errors stay local so the committed
      // random code is never disclosed through a failed approval redirect.
      return authorizationFailure(error);
    }
  }
  // Slow persistence must not expose a code that has already expired.
  return codeResponse(dependencies, parameters, saved, code);
}
