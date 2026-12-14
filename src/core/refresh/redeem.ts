import { tokenAudience } from '../resources.ts';
import { OAuthError } from '../errors.ts';
import { hash, scopes } from '../internal.ts';
import { scopeList } from '../../protocol/request.ts';
import { tokenResponse } from '../token/response.ts';
import type { HttpResponse } from '../types.ts';
import type { RefreshDependencies, RefreshExchangeRequest } from './contracts.ts';
import { applyRefreshPolicy, refreshPolicyInput } from './policy.ts';
import { createRefreshPair } from './token.ts';
import { requireRefreshToken, validateRefreshBindings, validateRefreshScopes } from './validation.ts';

/** Storage owns atomic consumption, successor persistence and replay revocation. */
export async function redeemRefreshToken(dependencies: RefreshDependencies,
  request: RefreshExchangeRequest,
): Promise<HttpResponse> {
  const { client, params, context } = request;
  const tokenHash = hash(requireRefreshToken(params));
  const record = await dependencies.store.findRefreshToken(tokenHash);
  validateRefreshBindings(record, tokenHash, client, context, dependencies.helpers.now(),
    dependencies.configuration.issuer);
  if (record.dpopJkt !== undefined && record.dpopJkt !== dependencies.dpopJkt) throw new OAuthError('invalid_grant');
  const resource = tokenAudience(params, dependencies, client, record);
  const original = scopes(record.scopes);
  const requested = params.has('scope') ? scopeList(params.get('scope')!) : original;
  validateRefreshScopes(requested, original, client);
  const input = await applyRefreshPolicy(dependencies, refreshPolicyInput({ client, record, resource, scopes: requested, context }));
  const issued = await dependencies.helpers.makeToken(input, record.grantId);
  const successor = createRefreshPair(dependencies.configuration, input, issued.record, record);
  // The store checks live expiry after hook awaits, while a consumed expired
  // predecessor still commits revocation for its linked grant.
  const result = await dependencies.store.rotateRefreshToken({
    tokenHash,
    version: record.version,
    now: dependencies.helpers.now(),
    accessToken: issued.record,
    refreshToken: successor.record,
  });
  if (result !== 'issued') throw new OAuthError('invalid_grant');
  const output = tokenResponse(issued, successor.token);
  dependencies.helpers.emitToken(input, issued.record.issuedAt);
  return output;
}
