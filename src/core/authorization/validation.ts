import { OAuthError } from '../errors.ts';
import type {
  AuthorizationCodeRecord, AuthorizationIdentity, AuthorizationTransaction, Client, RequestContext,
} from '../types.ts';
import type { AuthorizationRequestTarget, CodeExchangeParameters } from './contracts.ts';
import {
  AUTHORIZATION_GRANT_TYPE, AUTHORIZATION_RESPONSE_TYPE, DECISION_FIELDS, DECISIONS,
  IDENTITY_CONTROL_CHARACTERS, SESSION_ID_MAX_LENGTH, SUBJECT_ID_MAX_LENGTH,
} from './constants.ts';
import { hash } from '../internal.ts';
import { equalAuthorizationSecret, hasActiveAuthorizationLifetime } from './primitives.ts';
import { isCanonicalCodeChallenge } from './pkce.ts';

/** The authenticated actor is host-owned and copied before asynchronous work. */
export function validateAuthorizationIdentity(value: AuthorizationIdentity): AuthorizationIdentity {
  if (!value || typeof value !== 'object'
    || typeof value.subjectId !== 'string' || !value.subjectId.length || value.subjectId.length > SUBJECT_ID_MAX_LENGTH
    || typeof value.sessionId !== 'string' || !value.sessionId.length || value.sessionId.length > SESSION_ID_MAX_LENGTH
    || IDENTITY_CONTROL_CHARACTERS.test(value.subjectId + value.sessionId)) throw new OAuthError('invalid_request');
  return Object.freeze({ subjectId: value.subjectId, sessionId: value.sessionId });
}

/** Both bindings are required before a repository lookup can establish a redirect target. */
export function requireAuthorizationTarget(params: URLSearchParams): AuthorizationRequestTarget {
  const clientId = params.get('client_id');
  const redirectUri = params.get('redirect_uri');
  if (!clientId || !redirectUri) throw new OAuthError('invalid_request');
  return { clientId, redirectUri };
}

/** Registration must explicitly permit this grant; public clients use PKCE without a secret. */
export function validateAuthorizationGrant(client: Client): void {
  if (!client.grantTypes.includes(AUTHORIZATION_GRANT_TYPE)) throw new OAuthError('unauthorized_client');
  if (client.type === 'public' && !client.authenticationMethods.includes('none')) throw new OAuthError('unauthorized_client');
}

/** Credentials never belong in the browser authorization URL. */
export function validateAuthorizationResponseType(params: URLSearchParams): void {
  if (params.has('client_secret')) throw new OAuthError('invalid_request');
  const type = params.get('response_type');
  if (!type) throw new OAuthError('invalid_request');
  if (type !== AUTHORIZATION_RESPONSE_TYPE) throw new OAuthError('unsupported_response_type');
}

/** Only permissions registered for the current client may reach consent. */
export function validateAuthorizationScopes(requested: readonly string[], allowed: readonly string[]): void {
  for (const scope of requested) if (!allowed.includes(scope)) throw new OAuthError('invalid_scope');
}

/** A changed registration cannot redeem old code permissions it no longer allows. */
export function validateCodeScopes(approved: readonly string[], client: Client): void {
  for (const scope of approved) if (!client.scopes.includes(scope)) throw new OAuthError('invalid_grant');
}

/** POST decides one saved transaction; it cannot replace its client/URI/scopes. */
export function validateDecisionParameters(params: URLSearchParams): void {
  for (const name of params.keys()) if (!DECISION_FIELDS.has(name)) throw new OAuthError('invalid_request');
  if (!params.get('transaction_id') || !params.get('csrf_token') || !DECISIONS.has(params.get('decision') ?? '')) {
    throw new OAuthError('invalid_request');
  }
}

/** CSRF, actor, session, tenant and expiry must all match before trusting the saved redirect. */
export function validateDecisionTransaction(record: AuthorizationTransaction | null, transactionHash: string,
  actor: AuthorizationIdentity, context: RequestContext, csrfToken: string, now: number, issuer?: string,
): asserts record is AuthorizationTransaction {
  if (!record || record.issuer !== issuer || record.transactionHash !== transactionHash || record.subjectId !== actor.subjectId
    || record.tenantId !== context.tenantId || !equalAuthorizationSecret(record.sessionHash, hash(actor.sessionId))
    || !equalAuthorizationSecret(record.csrfHash, hash(csrfToken)) || !hasActiveAuthorizationLifetime(record, now)) {
    throw new OAuthError('invalid_request');
  }
}

/** Required exchange fields are checked before lookup; proof syntax is checked separately. */
export function requireCodeExchangeParameters(params: URLSearchParams): CodeExchangeParameters {
  const code = params.get('code');
  const redirectUri = params.get('redirect_uri');
  const verifier = params.get('code_verifier');
  if (!code || !redirectUri || !verifier) throw new OAuthError('invalid_request');
  return { code, redirectUri, verifier };
}

/** Match immutable bindings before permitting replay detection to revoke a grant. */
export function validateAuthorizationCodeBindings(record: AuthorizationCodeRecord | null, codeHash: string,
  client: Client, context: RequestContext, redirectUri: string, now: number, issuer?: string,
): asserts record is AuthorizationCodeRecord {
  if (!record || record.issuer !== issuer || record.codeHash !== codeHash || record.clientId !== client.id || record.tenantId !== context.tenantId
    || record.redirectUri !== redirectUri || !record.subjectId || !record.grantId
    || !isCanonicalCodeChallenge(record.codeChallenge) || !Number.isSafeInteger(record.issuedAt)
    || !Number.isSafeInteger(record.expiresAt) || record.issuedAt > now || record.expiresAt <= record.issuedAt) {
    throw new OAuthError('invalid_grant');
  }
  // No early expiresAt > now check: consumed expired codes still revoke live descendants.
  // Atomic storage separately rejects an unused expired code at commit.
}
