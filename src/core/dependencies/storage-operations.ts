import { OperationCancelledError, OperationTimeoutError } from '../errors.ts';
import type { GrantKey, OperationContext } from '../types.ts';
import type { OperationBindings } from './contracts.ts';

type StoreAction<T> = (operation: OperationContext) => Promise<T>;

/** Report revocation only after a store has committed the replay outcome. */
export function reportReplay(bindings: OperationBindings, grant: GrantKey, type: 'refresh_token' | 'authorization_code'): void {
  const refresh = type === 'refresh_token';
  const base = {
    operation: bindings.operation,
    timestamp: bindings.timestamp(),
    clientId: grant.clientId,
    grantId: grant.grantId,
    durationMs: bindings.scope.durationMs(),
  };
  bindings.emit({ ...base, name: refresh ? 'refresh_reuse_detected' : 'authorization_code_reuse_detected' });
  bindings.emit({ ...base, name: 'grant_revoked', reason: refresh ? 'refresh_reuse' : 'authorization_code_reuse' });
}

/** A read can be abandoned on cancellation. A write must settle before its result is known. */
export function storageOperations(bindings: OperationBindings) {
  const { scope } = bindings;
  function failed(error: unknown): never {
    if (!(error instanceof OperationTimeoutError || error instanceof OperationCancelledError)) {
      bindings.emit({ name: 'storage_failed', operation: bindings.operation, reason: 'storage_error',
        timestamp: bindings.timestamp(), durationMs: scope.durationMs() });
    }
    throw error;
  }
  function read<T>(action: StoreAction<T>): Promise<T> {
    return scope.read(action.bind(undefined, scope.context)).catch(failed);
  }
  function write<T>(action: StoreAction<T>): Promise<T> {
    return scope.write(action.bind(undefined, scope.context)).catch(failed);
  }
  return { read, write };
}
