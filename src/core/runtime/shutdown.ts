import { ShutdownTimeoutError } from '../errors.ts';
import type { ShutdownWaitParameters } from './contracts.ts';

/** Bound the caller's wait without racing or forcibly closing pending writes. */
export function waitForShutdown(parameters: ShutdownWaitParameters): Promise<void> {
  function observeDrain(resolve: () => void, reject: (error: unknown) => void): void {
    function timedOut(): void { parameters.onTimeout(); reject(new ShutdownTimeoutError()); }
    const timer = setTimeout(timedOut, parameters.timeoutMs);
    function completed(): void { clearTimeout(timer); resolve(); }
    function failed(error: unknown): void { clearTimeout(timer); reject(error); }
    void parameters.drain.then(completed, failed);
  }
  return new Promise<void>(observeDrain);
}
