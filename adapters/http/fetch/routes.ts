import { endpointPath } from '../../../src/core/management/configuration.ts';
import type { OperationRunner } from '../../../src/core/operation.ts';
import { DEFAULT_DECISION_PATH } from '../shared/constants.ts';
import type { FormEndpoint } from '../shared/contracts.ts';
import type { HttpRuntime } from '../shared/runtime.ts';
import { browserRequest } from './authorization.ts';
import { readForm } from './body.ts';
import type { FetchAuthorizationOptions } from './contracts.ts';
import { json, methodNotAllowed } from './response.ts';

export function routes(runtime: HttpRuntime<Request>, authorization?: FetchAuthorizationOptions) {
  const { endpoints } = runtime.server;
  const forms = new Map<string, FormEndpoint | FetchAuthorizationOptions>([[endpoints.token, 'token']]);
  if (endpoints.deviceAuthorization) forms.set(endpoints.deviceAuthorization, 'deviceAuthorization');
  if (endpoints.revocation) forms.set(endpoints.revocation, 'revoke');
  if (endpoints.introspection) forms.set(endpoints.introspection, 'introspect');
  const decision = endpointPath(authorization?.decisionPath ?? DEFAULT_DECISION_PATH);
  if (authorization && !endpoints.authorization) throw new TypeError('Authorization is disabled on the server');
  if (authorization && Object.values(endpoints).includes(decision)) throw new TypeError('Decision path conflicts with an OAuth endpoint');
  if (authorization) forms.set(decision, authorization);

  return async function dispatch(request: Request, scope: OperationRunner): Promise<Response> {
    scope.context.throwIfAborted();
    const path = new URL(request.url).pathname;
    const method = request.method;
    if (path === endpoints.metadata) {
      if (method !== 'GET' && method !== 'HEAD') return methodNotAllowed('GET, HEAD');
      return json(runtime.server.metadata(), method === 'HEAD');
    }
    if (authorization && path === endpoints.authorization) {
      if (method !== 'GET') return methodNotAllowed('GET');
      return browserRequest(runtime, authorization, request, scope);
    }
    const endpoint = forms.get(path);
    if (!endpoint) return new Response(null, { status: 404 });
    if (method !== 'POST') return methodNotAllowed('POST');
    const body = await readForm(request, scope);
    if (body instanceof Response) return body;
    if (typeof endpoint !== 'string') return browserRequest(runtime, endpoint, request, scope, body);
    const context = await runtime.readContext(request, scope);
    const result = await runtime.server[endpoint]({
      ...runtime.coreOptions(scope), method, body, headers: Object.fromEntries(request.headers),
      ...(context === undefined ? {} : { context }),
    });
    return json(result);
  };
}
