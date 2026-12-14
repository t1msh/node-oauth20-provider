import { OperationCancelledError, OperationTimeoutError } from './errors.ts';
import type { OperationContext, OperationOptions } from './types.ts';
import type { CancellationReason, OperationAction, OperationRunner, OperationState } from './operation/contracts.ts';
import { readOperation } from './operation/read.ts';
import { validateTimeout } from './operation/validation.ts';

export { validateTimeout } from './operation/validation.ts';
export type { OperationAction, OperationRunner } from './operation/contracts.ts';

/** Deadlines use elapsed time, independently of the injectable token expiry clock. */
export function createOperation(timeoutMs: number, options: OperationOptions = {}): OperationRunner {
  const timeout = Math.min(validateTimeout(timeoutMs), validateTimeout(options.timeoutMs ?? timeoutMs));
  const startedAt = performance.now();
  const state: OperationState = {
    startedAt, expiresAt: startedAt + timeout, controller: new AbortController(), external: options.signal,
    reason: undefined, timer: undefined, disposed: false,
  };
  const context: OperationContext = Object.freeze({
    signal: state.controller.signal,
    deadlineAt: Date.now() + timeout,
    throwIfAborted,
  });

  function cancel(reason: CancellationReason): void {
    if (state.reason) return;
    state.reason = reason;
    state.controller.abort(reason);
  }
  function throwIfAborted(): void {
    // Native synchronous work can block timer callbacks, so check elapsed time too.
    if (!state.reason && performance.now() >= state.expiresAt) cancel(new OperationTimeoutError());
    if (state.reason) throw state.reason;
  }
  function externalAbort(): void { cancel(new OperationCancelledError()); }
  function deadlineElapsed(): void { cancel(new OperationTimeoutError()); }
  function cancellationReason(): CancellationReason { return state.reason ?? new OperationCancelledError(); }
  async function read<T>(action: OperationAction<T>): Promise<T> {
    return readOperation({ context, action, cancellationReason });
  }
  async function write<T>(action: OperationAction<T>): Promise<T> {
    context.throwIfAborted();
    // Commit barrier: await the known outcome; never race persistence against a timer.
    return await action();
  }
  function abort(): void { cancel(new OperationCancelledError()); }
  function dispose(): void {
    if (state.disposed) return;
    state.disposed = true;
    if (state.timer !== undefined) clearTimeout(state.timer);
    state.external?.removeEventListener('abort', externalAbort);
  }
  function durationMs(): number { return Math.max(0, performance.now() - state.startedAt); }

  if (state.external?.aborted) externalAbort();
  else state.external?.addEventListener('abort', externalAbort, { once: true });
  if (!state.reason) state.timer = setTimeout(deadlineElapsed, timeout);

  return { context, read, write, abort, dispose, durationMs };
}
