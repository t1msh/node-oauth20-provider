import type { Request } from '@hapi/hapi';
import { createOperation } from '../../../src/core/operation.ts';
import type { OperationRunner } from '../../../src/core/operation.ts';
import { errorResponse } from '../../../src/protocol/response.ts';
import type { HapiDispatchParameters } from './contracts.ts';
import { observeRequestLifecycle } from '../shared/lifecycle.ts';
import { HttpRuntime } from '../shared/runtime.ts';
import { httpResponse } from './response.ts';
import { responseClosed } from './validation.ts';

/** One budget covers host hooks and remaining core work without racing writes. */
export class HapiAdapterRuntime extends HttpRuntime<Request> {
  public async dispatch({ request, h, endpoint, operation }: HapiDispatchParameters) {
    const scope = createOperation(this.timeoutMs);
    const lifecycle = observeRequestLifecycle(request.raw.req, request.raw.res, scope, request.events);
    try {
      const result = await operation(scope);
      return responseClosed(request) ? h.abandon : result;
    } catch (error) {
      if (responseClosed(request)) return h.abandon;
      const result = endpoint === 'resource' ? this.server.resourceError(error) : errorResponse(error, 'token');
      return httpResponse(h, result).takeover();
    } finally { lifecycle.dispose(); scope.dispose(); }
  }
}
