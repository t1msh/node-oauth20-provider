import { context } from '../internal.ts';
import { createOperation, validateTimeout } from '../operation.ts';
import { storageOperations } from '../dependencies/storage-operations.ts';
import { bindDependencies } from '../dependencies.ts';
import type { OperationRunner } from '../operation.ts';
import type { OperationName, RequestContext, ShutdownOptions } from '../types.ts';
import { StorageLifecycle } from './storage-lifecycle.ts';
import { waitForShutdown } from './shutdown.ts';
import { createRequestEmitter, reportOperationFailure, reportResponseFailure } from './events.ts';
import type { FailureEventParameters, OperationInput, RequestExecution, RunOperationParameters, RuntimeParameters } from './contracts.ts';

/** Owns lifecycle only. Individual protocol handlers live in their own modules. */
export class ServerRuntime {
  private readonly parameters: RuntimeParameters;
  private readonly storage: StorageLifecycle;
  private readonly active = new Map<OperationRunner, Promise<unknown>>();
  private closing = false;
  private shutdown: Promise<void> | undefined;

  constructor(parameters: RuntimeParameters) {
    this.parameters = parameters;
    this.storage = new StorageLifecycle(parameters);
  }

  public run<TRequest extends OperationInput, TResult>(input: RunOperationParameters<TRequest, TResult>): Promise<TResult> {
    if (this.closing) return Promise.reject(new Error('Authorization server is closed'));
    let execution: RequestExecution;
    try { execution = this.createExecution(input.name, input.request); }
    catch (error) { return Promise.reject(error); }
    const pending = this.execute(input, execution);
    this.active.set(execution.scope, pending);
    return pending;
  }

  public close(options: ShutdownOptions = {}): Promise<void> {
    const timeoutMs = validateTimeout(options.timeoutMs ?? this.parameters.configuration.shutdownTimeoutMs);
    this.closing = true;
    this.shutdown ??= this.drain();
    return waitForShutdown({ drain: this.shutdown, timeoutMs, onTimeout: this.abortDrain.bind(this) });
  }

  private createExecution(name: OperationName, input: OperationInput): RequestExecution {
    let requestContext: RequestContext;
    let scope: OperationRunner;
    try {
      requestContext = context(input.context);
      scope = createOperation(this.parameters.configuration.operationTimeoutMs, input);
    } catch (error) { this.reportPreparationFailure(name); throw error; }
    try {
      const emit = createRequestEmitter({ context: requestContext, telemetry: this.parameters.telemetry });
      const bindings = { options: this.parameters.options, scope, operation: name, emit, timestamp: this.parameters.clock.timestamp };
      const options = bindDependencies(bindings);
      return { ...this.parameters, options, context: requestContext, scope, storage: storageOperations(bindings) };
    } catch (error) { scope.dispose(); throw error; }
  }

  private async execute<TRequest extends OperationInput, TResult>(
    input: RunOperationParameters<TRequest, TResult>, execution: RequestExecution,
  ): Promise<TResult> {
    const events: FailureEventParameters = { name: input.name, scope: execution.scope,
      emit: createRequestEmitter({ context: execution.context, telemetry: execution.telemetry }), clock: execution.clock };
    try {
      await execution.scope.read(this.storage.initialize.bind(this.storage));
      const result = await input.handler({ request: input.request, execution });
      reportResponseFailure(result, events);
      return result;
    } catch (error) { reportOperationFailure(error, events); throw error; }
    finally { execution.scope.dispose(); this.active.delete(execution.scope); }
  }

  private async drain(): Promise<void> {
    await Promise.allSettled([...this.active.values()]);
    await this.storage.close();
  }

  private abortDrain(): void {
    for (const scope of this.active.keys()) scope.abort();
    this.storage.abortInitialization();
    this.parameters.telemetry.emit({ name: 'shutdown_timed_out', operation: 'close',
      reason: 'shutdown_timeout', timestamp: this.parameters.clock.timestamp() });
  }

  private reportPreparationFailure(name: OperationName): void {
    if (name === 'ready' || name === 'close') return;
    this.parameters.telemetry.emit({ name: name === 'authorize' || name === 'decide' ? 'authorization_denied' : 'token_rejected',
      operation: name, reason: 'internal_error', timestamp: this.parameters.clock.timestamp(), durationMs: 0 });
  }
}
