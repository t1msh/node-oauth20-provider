import type { AccessTokenRecord, Client, PolicyInput, RequestContext } from '../types.ts';
import type { RefreshDependencies, RefreshFlow, RefreshPair } from './contracts.ts';
import { createRefreshPair } from './token.ts';
import { redeemRefreshToken } from './redeem.ts';
import { canIssueInitialRefresh } from './validation.ts';

/** Bind configuration once; each named handler receives explicit request inputs. */
export function createRefreshFlow(dependencies: RefreshDependencies): RefreshFlow {
  function initial(input: PolicyInput, accessToken: AccessTokenRecord): RefreshPair | undefined {
    if (!canIssueInitialRefresh(input)) return undefined;
    return createRefreshPair(dependencies.configuration, input, accessToken);
  }
  function redeem(client: Client, params: URLSearchParams, context: RequestContext) {
    return redeemRefreshToken(dependencies, { client, params, context });
  }
  return { initial, redeem };
}
