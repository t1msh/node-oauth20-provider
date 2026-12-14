import type { AuthorizationDecisionRequest, AuthorizationRequest, Client, RequestContext } from '../types.ts';
import type { AuthorizationDependencies, AuthorizationFlow } from './contracts.ts';
import { authorizeRequest } from './authorize.ts';
import { decideAuthorization } from './decision.ts';
import { redeemAuthorizationCode } from './redeem.ts';

/** The small factory binds only per-instance dependencies; handlers have explicit inputs. */
export function createAuthorizationFlow(dependencies: AuthorizationDependencies): AuthorizationFlow {
  function authorize(request: AuthorizationRequest) {
    return authorizeRequest(dependencies, request);
  }
  function decide(request: AuthorizationDecisionRequest) {
    return decideAuthorization(dependencies, request);
  }
  function redeem(client: Client, params: URLSearchParams, context: RequestContext) {
    return redeemAuthorizationCode(dependencies, { client, params, context });
  }
  return { authorize, decide, redeem };
}
