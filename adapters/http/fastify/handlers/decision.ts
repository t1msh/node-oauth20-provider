import type { FastifyReply, FastifyRequest } from 'fastify';
import type { AuthorizationIdentity, HttpResponse } from 'oauth20-provider';
import type { OperationRunner } from '../../../../src/core/operation.ts';
import { validateFormContentType } from '../../../../src/protocol/validation.ts';
import { header } from '../../../../src/protocol/request.ts';
import type { FastifyAuthorizationOptions, FastifyOAuthHandler } from '../contracts.ts';
import type { FastifyRuntime } from '../runtime.ts';
import { requestHeaders } from '../../shared/request.ts';
import { identityRequired, invalidBody, send } from '../response.ts';

export function createDecisionHandler(runtime: FastifyRuntime, settings: FastifyAuthorizationOptions): FastifyOAuthHandler {
  return async function decision(request: FastifyRequest, reply: FastifyReply): Promise<void> {
    async function decide(scope: OperationRunner): Promise<void> {
      // Decisions share the token endpoint's strict UTF-8 Content-Type and raw duplicate checks.
      try { validateFormContentType(header(requestHeaders(request.raw), 'content-type')); }
      catch { invalidBody(reply); return; }
      if (typeof request.body !== 'string') { invalidBody(reply); return; }
      const body = request.body;
      function getIdentity(): AuthorizationIdentity | null | Promise<AuthorizationIdentity | null> {
        return settings.getIdentity(request, scope.context);
      }
      const identity = await scope.read(getIdentity);
      if (!identity) { identityRequired(reply); return; }
      const actor = identity;
      const context = await runtime.readContext(request, scope);
      function commitDecision(): Promise<HttpResponse> {
        return runtime.server.decide({ body, identity: actor, ...runtime.coreOptions(scope),
          ...(context === undefined ? {} : { context }) });
      }
      send(reply, await scope.write(commitDecision));
    }
    await runtime.dispatch(request, reply, decide);
  };
}
