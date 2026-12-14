import { requestedGrant } from '../resources.ts';
import { authorizationThumbprint } from '../dpop/proof.ts';
import { randomUUID } from 'node:crypto';
import { OAuthError } from '../errors.ts';
import { context, hash } from '../internal.ts';
import { form, scopeList } from '../../protocol/request.ts';
import type { AuthorizationRequest, AuthorizationResult, AuthorizationTransaction, ConsentChallenge } from '../types.ts';
import type { AuthorizationDependencies, RedirectTarget } from './contracts.ts';
import { applyAuthorizationPolicy, authorizationPolicyInput, findAuthorizationClient } from './clients.ts';
import { requireCodeChallenge } from './pkce.ts';
import { authorizationFailure, validateAuthorizationRedirect } from './redirect.ts';
import { authorizationExpiry, generateAuthorizationSecret, hasActiveAuthorizationLifetime } from './primitives.ts';
import { trySavedConsent } from './consent.ts';
import {
  validateAuthorizationGrant, validateAuthorizationIdentity,
  validateAuthorizationResponseType, validateAuthorizationScopes, requireAuthorizationTarget,
} from './validation.ts';

function consentChallenge(record: AuthorizationTransaction, transactionId: string, csrfToken: string): ConsentChallenge {
  return Object.freeze({
    kind: 'consent',
    transactionId,
    csrfToken,
    clientId: record.clientId,
    scopes: Object.freeze([...record.scopes]),
    resource: record.resource,
    ...(record.resources ? { resources: Object.freeze([...record.resources]) } : {}),
    expiresAt: record.expiresAt,
  });
}

/** Browser request validation ends in a consent challenge or a trusted redirect. */
export async function authorizeRequest(dependencies: AuthorizationDependencies,
  request: AuthorizationRequest,
): Promise<AuthorizationResult> {
  let target: RedirectTarget | undefined;
  try {
    const actor = validateAuthorizationIdentity(request.identity);
    const trustedContext = context(request.context);
    const params = form(request.query, dependencies.resources.length > 1);
    const { clientId, redirectUri } = requireAuthorizationTarget(params);
    const client = await findAuthorizationClient(dependencies, clientId, trustedContext);
    validateAuthorizationRedirect(redirectUri, client);
    const state = params.get('state');
    const issuer = dependencies.configuration.issuer;
    const binding = issuer === undefined ? {} : { issuer };
    target = { uri: redirectUri, ...binding, ...(state === null ? {} : { state }) };
    validateAuthorizationResponseType(params);
    validateAuthorizationGrant(client);
    const challenge = requireCodeChallenge(params);
    const grant = requestedGrant(params, dependencies, client);
    if (client.requireDPoP && !dependencies.dpopEnabled) throw new OAuthError('unauthorized_client');
    const dpopJkt = authorizationThumbprint(params, dependencies.dpopEnabled);
    const requested = params.has('scope') ? scopeList(params.get('scope')!) : client.defaultScopes ?? [];
    validateAuthorizationScopes(requested, client.scopes);
    const input = await applyAuthorizationPolicy(dependencies, authorizationPolicyInput({
      client, subjectId: actor.subjectId, scopes: requested, ...grant, context: trustedContext,
    }));
    const transactionId = generateAuthorizationSecret();
    const csrfToken = generateAuthorizationSecret();
    const issuedAt = dependencies.helpers.now();
    const record: AuthorizationTransaction = Object.freeze({
      ...binding,
      transactionHash: hash(transactionId),
      version: randomUUID(),
      csrfHash: hash(csrfToken),
      sessionHash: hash(actor.sessionId),
      subjectId: actor.subjectId,
      clientId: client.id,
      ...(trustedContext.tenantId === undefined ? {} : { tenantId: trustedContext.tenantId }),
      scopes: Object.freeze([...input.scopes]),
      ...grant,
      ...(dpopJkt ? { dpopJkt } : {}),
      redirectUri,
      ...(state === null ? {} : { state }),
      codeChallenge: challenge,
      issuedAt,
      expiresAt: authorizationExpiry(issuedAt, dependencies.configuration.transactionTtl),
    });
    await dependencies.store.saveAuthorizationTransaction(record);
    if (!hasActiveAuthorizationLifetime(record, dependencies.helpers.now())) throw new OAuthError('invalid_request');
    const consent = await trySavedConsent(dependencies, record, trustedContext);
    if (consent) return consent;
    if (!hasActiveAuthorizationLifetime(record, dependencies.helpers.now())) throw new OAuthError('invalid_request');
    return consentChallenge(record, transactionId, csrfToken);
  } catch (error) {
    return authorizationFailure(error, target);
  }
}
