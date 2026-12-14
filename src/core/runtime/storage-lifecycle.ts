import { createOperation } from '../operation.ts';
import type { OperationRunner } from '../operation.ts';
import { OperationCancelledError, OperationTimeoutError } from '../errors.ts';
import type { RuntimeParameters } from './contracts.ts';

function ignoreRejectedInitialization(): void {}

/** Shared initialization is separate from any individual request's cancellation. */
export class StorageLifecycle {
  private readonly parameters: RuntimeParameters;
  private initialization: Promise<void> | undefined;
  private initializationScope: OperationRunner | undefined;

  constructor(parameters: RuntimeParameters) { this.parameters = parameters; }

  public initialize(): Promise<void> {
    if (!this.initialization) {
      this.initializationScope = createOperation(this.parameters.configuration.operationTimeoutMs);
      this.initialization = Promise.resolve().then(this.initializeStorage.bind(this, this.initializationScope));
      void this.initialization.catch(ignoreRejectedInitialization);
    }
    return this.initialization;
  }

  public abortInitialization(): void { this.initializationScope?.abort(); }

  public async close(): Promise<void> {
    if (this.initialization) await this.initialization.catch(ignoreRejectedInitialization);
    const cleanup = createOperation(this.parameters.configuration.shutdownTimeoutMs);
    try { await this.parameters.options.store.close?.(cleanup.context); }
    catch (error) { this.reportStorageFailure(error, 'close'); throw error; }
    finally { cleanup.dispose(); }
  }

  private async initializeStorage(scope: OperationRunner): Promise<void> {
    try {
      scope.context.throwIfAborted();
      await this.parameters.options.store.init?.(scope.context);
    } catch (error) {
      // Only a settled initialization may be retried. A caller timeout leaves it shared.
      this.initialization = undefined;
      this.reportStorageFailure(error, 'ready');
      throw error;
    } finally {
      this.initializationScope = undefined;
      scope.dispose();
    }
  }

  private reportStorageFailure(error: unknown, operation: 'ready' | 'close'): void {
    if (error instanceof OperationTimeoutError || error instanceof OperationCancelledError) return;
    this.parameters.telemetry.emit({ name: 'storage_failed', operation,
      reason: 'storage_error', timestamp: this.parameters.clock.timestamp() });
  }
}
