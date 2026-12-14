import type { OperationRunner } from '../../../src/core/operation.ts';
import { consentChallenge, identityRequiredResponse } from '../shared/response.ts';
import type { HttpRuntime } from '../shared/runtime.ts';
import type { FetchAuthorizationOptions } from './contracts.ts';
import { json, secureConsent } from './response.ts';

export async function browserRequest(runtime: HttpRuntime<Request>, settings: FetchAuthorizationOptions,
  request: Request, scope: OperationRunner, decisionBody?: string): Promise<Response> {
  function readIdentity() { return settings.getIdentity(request, scope.context); }
  const identity = await scope.read(readIdentity);
  if (!identity) return json(identityRequiredResponse());
  const context = await runtime.readContext(request, scope);
  const options = { ...runtime.coreOptions(scope), identity, ...(context === undefined ? {} : { context }) };
  if (decisionBody !== undefined) {
    return json(await runtime.server.decide({ ...options, body: decisionBody }));
  }
  const result = await runtime.server.authorize({ ...options, query: new URL(request.url).search.slice(1) });
  if (!consentChallenge(result)) return json(result);
  const challenge = result;
  function render() { return settings.renderConsent(challenge, request, scope.context); }
  return secureConsent(await scope.write(render));
}
