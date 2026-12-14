import type { ReadOperationParameters } from './contracts.ts';

/** A cancelled read discards late results; it can no longer resume a credential write. */
export function readOperation<T>(parameters: ReadOperationParameters<T>): Promise<T> {
  const { context, action, cancellationReason } = parameters;
  context.throwIfAborted();
  return new Promise<T>(waitForRead);

  function waitForRead(resolve: (value: T | PromiseLike<T>) => void, reject: (reason: unknown) => void): void {
    let settled = false;

    function finish(success: boolean, value: unknown): void {
      if (settled) return;
      settled = true;
      context.signal.removeEventListener('abort', onAbort);
      if (success) resolve(value as T);
      else reject(value);
    }
    function onAbort(): void { finish(false, cancellationReason()); }
    function invokeRead(): T | Promise<T> {
      context.throwIfAborted();
      return action();
    }
    function readResolved(value: T): void {
      try { context.throwIfAborted(); finish(true, value); }
      catch (error) { finish(false, error); }
    }
    function readRejected(error: unknown): void { finish(false, error); }

    context.signal.addEventListener('abort', onAbort, { once: true });
    if (context.signal.aborted) { onAbort(); return; }
    // Attach both handlers before invoking host code, including late rejection handling.
    void Promise.resolve().then(invokeRead).then(readResolved, readRejected);
  }
}
