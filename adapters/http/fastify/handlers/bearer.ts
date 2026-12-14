import type { FastifyReply, FastifyRequest, preHandlerAsyncHookHandler } from 'fastify';
import type { OperationRunner } from '../../../../src/core/operation.ts';
import type { FastifyBearerOptions } from '../contracts.ts';
import type { FastifyRuntime } from '../runtime.ts';
import { proofTarget } from '../../shared/target.ts';
import { requestHeaders, requestQuery } from '../../shared/request.ts';
import { responseClosed } from '../validation.ts';

export function createBearerHandler(runtime: FastifyRuntime, settings: FastifyBearerOptions): preHandlerAsyncHookHandler {
  const scopes = settings.scopes === undefined ? undefined : Object.freeze([...settings.scopes]);
  const resource = settings.resource;
  const publicOrigin = settings.publicOrigin;
  return async function bearer(request: FastifyRequest, reply: FastifyReply): Promise<void> {
    async function authenticate(scope: OperationRunner): Promise<void> {
      // A host's stale value must never survive a failed authentication attempt.
      Object.defineProperty(request, 'oauth', { value: undefined, writable: false, configurable: true, enumerable: true });
      const context = await runtime.readContext(request, scope);
      const auth = await runtime.server.authenticate({
        ...proofTarget(request.method, request.raw.url ?? request.url, publicOrigin),
        headers: requestHeaders(request.raw), query: requestQuery(request.raw.url ?? request.url),
        ...runtime.coreOptions(scope), ...(scopes === undefined ? {} : { requiredScopes: scopes }),
        ...(resource === undefined ? {} : { resource }), ...(context === undefined ? {} : { context }) });
      scope.context.throwIfAborted();
      if (responseClosed(reply)) return;
      Object.defineProperty(request, 'oauth', {
        value: Object.freeze({ ...auth, scopes: Object.freeze([...auth.scopes]) }),
        writable: false, configurable: true, enumerable: true,
      });
    }
    await runtime.dispatch(request, reply, authenticate);
  };
}
