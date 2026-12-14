import type { FastifyReply, FastifyRequest } from 'fastify';
import { createOperation } from '../../../src/core/operation.ts';
import type { OperationRunner } from '../../../src/core/operation.ts';
import type { AdapterAction, RequestOperation } from './contracts.ts';
import { observeRequestLifecycle } from '../shared/lifecycle.ts';
import { HttpRuntime } from '../shared/runtime.ts';
import { send } from './response.ts';
import { responseClosed } from './validation.ts';

/** One request budget covers parsing, trusted hooks and the remaining core operation. */
export class FastifyRuntime extends HttpRuntime<FastifyRequest> {
  private readonly operations = new WeakMap<FastifyRequest, RequestOperation>();

  public begin(request: FastifyRequest, reply: FastifyReply): RequestOperation {
    const existing = this.operations.get(request);
    if (existing) return existing;
    const scope = createOperation(this.timeoutMs);
    const lifecycle = observeRequestLifecycle(request.raw, reply.raw, scope);
    const operation: RequestOperation = { scope, lifecycle, abortListener: abortedBeforeHandler, running: false };
    this.operations.set(request, operation);
    const runtime = this;
    function abortedBeforeHandler(): void {
      // Parsing has no commit in progress. Once dispatched, only its known outcome may reply.
      if (!operation.running) {
        if (!responseClosed(reply)) send(reply, runtime.server.resourceError(scope.context.signal.reason));
        runtime.finish(request);
      }
    }
    scope.context.signal.addEventListener('abort', abortedBeforeHandler, { once: true });
    // Lifecycle observation can abort synchronously when the transport was already closed.
    if (scope.context.signal.aborted) abortedBeforeHandler();
    return operation;
  }

  public finish(request: FastifyRequest): void {
    const operation = this.operations.get(request);
    if (!operation) return;
    operation.lifecycle.dispose();
    operation.scope.context.signal.removeEventListener('abort', operation.abortListener);
    operation.scope.dispose();
    this.operations.delete(request);
  }

  public responseFinished(request: FastifyRequest): void {
    // A renderer may send before its promise settles; keep that write barrier observed.
    if (!this.operations.get(request)?.running) this.finish(request);
  }

  public async dispatch(request: FastifyRequest, reply: FastifyReply, action: AdapterAction): Promise<void> {
    if (responseClosed(reply)) {
      this.finish(request);
      if (!reply.sent) reply.hijack();
      return;
    }
    const operation = this.begin(request, reply);
    operation.running = true;
    try { await action(operation.scope); }
    catch (error) { send(reply, this.server.resourceError(error)); }
    finally {
      this.finish(request);
      // A disconnected async hook must not continue into the host resource handler.
      if (!reply.sent && responseClosed(reply)) reply.hijack();
    }
  }
}
