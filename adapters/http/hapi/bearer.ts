import type { Lifecycle, Request, ResponseToolkit } from '@hapi/hapi';
import type { OperationRunner } from '../../../src/core/operation.ts';
import type { HapiBearerOptions, HapiOAuthAppState } from './contracts.ts';
import type { HapiAdapterRuntime } from './runtime.ts';
import { proofTarget } from '../shared/target.ts';
import { requestHeaders, requestQuery } from '../shared/request.ts';
import { responseClosed } from './validation.ts';

/** A native pre-handler stops on OAuth errors and exposes only request-local authority. */
export function bearerPreHandler(runtime: HapiAdapterRuntime, options: HapiBearerOptions): Lifecycle.Method {
  const requiredScopes = options.scopes === undefined ? undefined : [...options.scopes];
  const resource = options.resource;
  const publicOrigin = options.publicOrigin;
  return bearer;

  function bearer(request: Request, h: ResponseToolkit) {
    const app = request.app as HapiOAuthAppState;
    delete app.oauth;
    async function authenticate(scope: OperationRunner) {
      const context = await runtime.readContext(request, scope);
      const auth = await runtime.server.authenticate({
        ...proofTarget(request.method.toUpperCase(), request.raw.req.url ?? request.path, publicOrigin),
        headers: requestHeaders(request.raw.req), query: requestQuery(request.raw.req.url ?? ''),
        ...runtime.coreOptions(scope), ...(context === undefined ? {} : { context }),
        ...(requiredScopes === undefined ? {} : { requiredScopes }), ...(resource === undefined ? {} : { resource }) });
      scope.context.throwIfAborted();
      if (responseClosed(request)) return h.abandon;
      app.oauth = Object.freeze({ ...auth, scopes: Object.freeze([...auth.scopes]) });
      return h.continue;
    }
    return runtime.dispatch({ request, h, endpoint: 'resource', operation: authenticate });
  }
}
