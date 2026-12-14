import type { AuthorizationServer, OperationOptions, RequestContext } from 'oauth20-provider';
import type { OperationRunner } from '../../../src/core/operation.ts';
import type { HttpRuntimeOptions } from './contracts.ts';

/** Host callbacks and core share one budget, including time already spent in the adapter. */
export class HttpRuntime<Request> {
  public readonly server: AuthorizationServer;
  protected readonly timeoutMs: number;
  private readonly getContext: HttpRuntimeOptions<Request>['getContext'];

  constructor(options: HttpRuntimeOptions<Request>) {
    this.server = options.server;
    this.timeoutMs = options.timeoutMs;
    this.getContext = options.getContext;
  }

  public coreOptions(scope: OperationRunner): OperationOptions {
    scope.context.throwIfAborted();
    const remaining = Math.ceil(this.timeoutMs - scope.durationMs());
    return { signal: scope.context.signal, timeoutMs: Math.max(1, remaining) };
  }

  public readContext(request: Request, scope: OperationRunner): Promise<RequestContext | undefined> {
    const provider = this.getContext;
    function read(): RequestContext | Promise<RequestContext> | undefined {
      return provider?.(request, scope.context);
    }
    return scope.read(read);
  }
}
