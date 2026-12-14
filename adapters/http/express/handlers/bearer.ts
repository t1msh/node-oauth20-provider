import type { RequestHandler } from 'express';
import type { OperationRunner } from '../../../../src/core/operation.ts';
import type { BearerMiddlewareOptions } from '../contracts.ts';
import type { AdapterRuntime } from '../runtime.ts';
import { proofTarget } from '../../shared/target.ts';
import { requestHeaders, requestQuery } from '../../shared/request.ts';
import { responseClosed } from '../validation.ts';

export function createBearerHandler(runtime: AdapterRuntime, settings: BearerMiddlewareOptions): RequestHandler {
  const requiredScopes = settings.scopes === undefined ? undefined : [...settings.scopes];
  const resource = settings.resource;
  const publicOrigin = settings.publicOrigin;

  return function bearer(request, response, next): void {
    delete response.locals.oauth;

    async function authenticateBearer(scope: OperationRunner): Promise<void> {
      const context = await runtime.readContext(request, scope);
      const auth = await runtime.server.authenticate({
        ...proofTarget(request.method, request.originalUrl, publicOrigin),
        ...runtime.coreOptions(scope), headers: requestHeaders(request), query: requestQuery(request.originalUrl),
        ...(requiredScopes === undefined ? {} : { requiredScopes }),
        ...(resource === undefined ? {} : { resource }),
        ...(context === undefined ? {} : { context }),
      });
      scope.context.throwIfAborted();
      if (responseClosed(response)) return;
      response.locals.oauth = Object.freeze({ ...auth, scopes: Object.freeze([...auth.scopes]) });
      next();
    }

    void runtime.dispatch({ request, response, next, operation: authenticateBearer });
  };
}
