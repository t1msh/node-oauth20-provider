import { context, hash, scopes } from '../internal.ts';
import { form } from '../../protocol/request.ts';
import type { AuthorizationDecisionRequest, HttpResponse } from '../types.ts';
import type { AuthorizationDependencies, RedirectTarget } from './contracts.ts';
import { validateCurrentAuthorizationClient } from './clients.ts';
import { denyConsent } from './consent.ts';
import { issueAuthorizationCode } from './issue-code.ts';
import { authorizationFailure, authorizationTarget } from './redirect.ts';
import { validateAuthorizationIdentity, validateDecisionParameters, validateDecisionTransaction } from './validation.ts';

/** A decision loads all authority from saved state, never from POST replacements. */
export async function decideAuthorization(dependencies: AuthorizationDependencies,
  request: AuthorizationDecisionRequest,
): Promise<HttpResponse> {
  let target: RedirectTarget | undefined;
  try {
    const actor = validateAuthorizationIdentity(request.identity);
    const trustedContext = context(request.context);
    const params = form(request.body);
    validateDecisionParameters(params);
    const transactionHash = hash(params.get('transaction_id')!);
    const found = await dependencies.store.findAuthorizationTransaction(transactionHash);
    validateDecisionTransaction(found, transactionHash, actor, trustedContext, params.get('csrf_token')!,
      dependencies.helpers.now(), dependencies.configuration.issuer);
    const transaction = Object.freeze({ ...found, scopes: scopes(found.scopes) });
    await validateCurrentAuthorizationClient(dependencies, transaction, trustedContext);
    target = authorizationTarget(transaction);
    if (params.get('decision') === 'deny') return await denyConsent(dependencies, transaction);
    return await issueAuthorizationCode(dependencies, { transaction, rememberConsent: true });
  } catch (error) {
    return authorizationFailure(error, target);
  }
}
