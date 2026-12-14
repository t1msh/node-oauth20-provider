import type { FastifyReply, FastifyRequest } from 'fastify';
import type { AuthorizationIdentity, AuthorizationResult } from 'oauth20-provider';
import type { OperationRunner } from '../../../../src/core/operation.ts';
import type { FastifyAuthorizationOptions, FastifyOAuthHandler } from '../contracts.ts';
import type { FastifyRuntime } from '../runtime.ts';
import { requestQuery } from '../../shared/request.ts';
import { consentHeaders, identityRequired, send } from '../response.ts';
import { consentChallenge } from '../../shared/response.ts';
import { responseClosed } from '../validation.ts';

export function createAuthorizationHandler(runtime: FastifyRuntime, settings: FastifyAuthorizationOptions): FastifyOAuthHandler {
  return async function authorization(request: FastifyRequest, reply: FastifyReply): Promise<void> {
    async function authorize(scope: OperationRunner): Promise<void> {
      function getIdentity(): AuthorizationIdentity | null | Promise<AuthorizationIdentity | null> {
        return settings.getIdentity(request, scope.context);
      }
      const identity = await scope.read(getIdentity);
      if (!identity) { identityRequired(reply); return; }
      const actor = identity;
      const context = await runtime.readContext(request, scope);
      function beginAuthorization(): Promise<AuthorizationResult> {
        return runtime.server.authorize({ query: requestQuery(request.raw.url ?? request.url), identity: actor, ...runtime.coreOptions(scope),
          ...(context === undefined ? {} : { context }) });
      }
      const result = await scope.write(beginAuthorization);
      if (responseClosed(reply)) return;
      if (!consentChallenge(result)) { send(reply, result); return; }
      const challenge = result;
      consentHeaders(reply);
      function renderConsent(): void | Promise<void> {
        return settings.renderConsent(challenge, request, reply, scope.context);
      }
      await scope.write(renderConsent);
    }
    await runtime.dispatch(request, reply, authorize);
  };
}
