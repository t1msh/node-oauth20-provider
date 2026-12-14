import type { RequestHandler } from 'express';
import type { OperationRunner } from '../../../../src/core/operation.ts';
import type { AuthorizationIdentity } from '../../../../src/core/types.ts';
import { AUTHORIZATION_METHOD } from '../../shared/constants.ts';
import type { AuthorizationMiddlewareOptions } from '../contracts.ts';
import type { AdapterRuntime } from '../runtime.ts';
import { requestQuery } from '../../shared/request.ts';
import { consentHeaders, identityRequired, invalidBody, send } from '../response.ts';
import { consentChallenge } from '../../shared/response.ts';
import { responseClosed } from '../validation.ts';

export function createAuthorizationHandler(runtime: AdapterRuntime, settings: AuthorizationMiddlewareOptions): RequestHandler {
  return function authorization(request, response, next): void {
    if (request.method !== AUTHORIZATION_METHOD) { invalidBody(response); return; }

    async function authorize(scope: OperationRunner): Promise<void> {
      function readIdentity(): AuthorizationIdentity | null | Promise<AuthorizationIdentity | null> {
        return settings.getIdentity(request, scope.context);
      }
      const identity = await scope.read(readIdentity);
      if (!identity) { identityRequired(response); return; }
      const context = await runtime.readContext(request, scope);
      const result = await runtime.server.authorize({ query: requestQuery(request.originalUrl), identity,
        ...runtime.coreOptions(scope), ...(context === undefined ? {} : { context }) });
      if (responseClosed(response)) return;
      if (consentChallenge(result)) {
        const challenge = result;
        consentHeaders(response);
        function renderConsent(): void | Promise<void> { return settings.renderConsent(challenge, request, response, scope.context); }
        // Rendering can write bytes. Await its known outcome instead of racing it.
        await scope.write(renderConsent);
      } else send(response, result);
    }

    void runtime.dispatch({ request, response, next, operation: authorize });
  };
}
