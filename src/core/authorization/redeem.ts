import { tokenAudience } from '../resources.ts';
import { OAuthError } from '../errors.ts';
import { hash, scopes } from '../internal.ts';
import { tokenResponse } from '../token/response.ts';
import type { HttpResponse } from '../types.ts';
import type { AuthorizationDependencies, AuthorizationExchangeRequest } from './contracts.ts';
import { applyAuthorizationPolicy, authorizationPolicyInput } from './clients.ts';
import { validateCodeProof, validateCodeVerifier } from './pkce.ts';
import { validateAuthorizationRedirect } from './redirect.ts';
import {
  requireCodeExchangeParameters, validateAuthorizationCodeBindings, validateAuthorizationGrant, validateCodeScopes,
} from './validation.ts';

/** A verified proof is required before the atomic store can consume or revoke a code. */
export async function redeemAuthorizationCode(dependencies: AuthorizationDependencies,
  request: AuthorizationExchangeRequest,
): Promise<HttpResponse> {
  const { client, params, context } = request;
  const exchange = requireCodeExchangeParameters(params);
  validateCodeVerifier(exchange.verifier);
  const codeHash = hash(exchange.code);
  const found = await dependencies.store.findAuthorizationCode(codeHash);
  validateAuthorizationCodeBindings(found, codeHash, client, context, exchange.redirectUri,
    dependencies.helpers.now(), dependencies.configuration.issuer);
  validateCodeProof(exchange.verifier, found.codeChallenge);
  if (found.dpopJkt !== undefined && found.dpopJkt !== dependencies.dpopJkt) throw new OAuthError('invalid_grant');
  const resource = tokenAudience(params, dependencies, client, found);
  try { validateAuthorizationRedirect(exchange.redirectUri, client); }
  catch { throw new OAuthError('invalid_grant'); }
  validateAuthorizationGrant(client);
  const record = Object.freeze({ ...found, scopes: scopes(found.scopes) });
  validateCodeScopes(record.scopes, client);
  const input = await applyAuthorizationPolicy(dependencies, authorizationPolicyInput({
    client, subjectId: record.subjectId, scopes: record.scopes, resource, context,
    ...(record.resources ? { resources: Object.freeze([...record.resources]) } : {}),
  }));
  const issued = await dependencies.helpers.makeToken(input, record.grantId);
  const refresh = dependencies.helpers.initialRefresh?.(input, issued.record);
  // Unused expiry and valid replay are separate atomic store decisions. Expired
  // consumed records still revoke live descendants, so bindings stay available.
  const result = await dependencies.store.redeemAuthorizationCode({
    codeHash,
    version: record.version,
    now: dependencies.helpers.now(),
    accessToken: issued.record,
    ...(refresh === undefined ? {} : { refreshToken: refresh.record }),
  });
  if (result !== 'issued') throw new OAuthError('invalid_grant');
  const output = tokenResponse(issued, refresh?.token);
  dependencies.helpers.emitToken(input, issued.record.issuedAt);
  return output;
}
