import type { AuthContext, AuthorizationServer } from 'oauth20-provider';
import { DEFAULT_OPERATION_TIMEOUT_MS } from '../../../src/core/constants.ts';
import { createOperation, validateTimeout } from '../../../src/core/operation.ts';
import { proofTarget } from '../shared/target.ts';
import { HttpRuntime } from '../shared/runtime.ts';
import type { FetchAdapter, FetchAdapterOptions, FetchBearerOptions } from './contracts.ts';
import { json } from './response.ts';
import { routes } from './routes.ts';

export type { FetchAdapter, FetchAdapterOptions, FetchAuthorizationOptions, FetchBearerOptions } from './contracts.ts';

/** Accept standard Request objects without starting a listener. */
export function createFetchAdapter(server: AuthorizationServer, options: FetchAdapterOptions = {}): FetchAdapter {
  const timeoutMs = validateTimeout(options.operationTimeoutMs ?? DEFAULT_OPERATION_TIMEOUT_MS);
  const runtime = new HttpRuntime<Request>({ server, timeoutMs, getContext: options.getContext });
  const dispatch = routes(runtime, options.authorization);

  async function fetch(request: Request): Promise<Response> {
    const scope = createOperation(timeoutMs, { signal: request.signal });
    try { return await dispatch(request, scope); }
    catch (error) { return json(server.resourceError(error), request.method === 'HEAD'); }
    finally { scope.dispose(); }
  }

  async function authenticate(request: Request, settings: FetchBearerOptions = {}): Promise<AuthContext | Response> {
    const scope = createOperation(timeoutMs, { signal: request.signal });
    try {
      const { scopes, resource, publicOrigin } = settings;
      const requiredScopes = scopes && [...scopes];
      const context = await runtime.readContext(request, scope);
      const auth = await server.authenticate({
        ...runtime.coreOptions(scope), headers: Object.fromEntries(request.headers),
        ...proofTarget(request.method, new URL(request.url).pathname, publicOrigin),
        query: new URL(request.url).search.slice(1),
        ...(context === undefined ? {} : { context }),
        ...(requiredScopes === undefined ? {} : { requiredScopes }),
        ...(resource === undefined ? {} : { resource }),
      });
      scope.context.throwIfAborted();
      return auth;
    } catch (error) { return json(server.resourceError(error), request.method === 'HEAD'); }
    finally { scope.dispose(); }
  }
  return { fetch, authenticate };
}
