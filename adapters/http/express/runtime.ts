import type { Request } from 'express';
import { createOperation } from '../../../src/core/operation.ts';
import type { OperationRunner } from '../../../src/core/operation.ts';
import type { DispatchParameters } from './contracts.ts';
import { observeRequestLifecycle } from '../shared/lifecycle.ts';
import { HttpRuntime } from '../shared/runtime.ts';
import { send } from './response.ts';
import { responseClosed } from './validation.ts';

/** One adapter deadline covers host hooks and the remaining core operation. */
export class AdapterRuntime extends HttpRuntime<Request> {
  public async dispatch(parameters: DispatchParameters): Promise<void> {
    const { request, response, next, operation } = parameters;
    const scope = createOperation(this.timeoutMs);
    const lifecycle = observeRequestLifecycle(request, response, scope);
    try { await operation(scope); }
    catch (error) {
      if (responseClosed(response)) return;
      if (response.headersSent) next(error);
      else send(response, this.server.resourceError(error));
    } finally { lifecycle.dispose(); scope.dispose(); }
  }
}
