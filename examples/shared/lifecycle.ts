import { ShutdownTimeoutError } from 'oauth20-provider';
import type { AuthorizationServer } from 'oauth20-provider';
import { DEMO_DEFAULT_PORT, DEMO_SHUTDOWN_TIMEOUT_MS } from './constants.ts';
import type { DemoClose, DemoShutdownParameters, RemoveSignalHandlers } from './contracts.ts';

/** Accept ephemeral port zero while rejecting invalid listener configuration. */
export function readDemoPort(): number {
  const port = Number(process.env.PORT ?? DEMO_DEFAULT_PORT);
  if (!Number.isInteger(port) || port < 0 || port > 65535) throw new Error('PORT must be an integer between 0 and 65535');
  return port;
}

/** Bound each close attempt, but keep the process alive until pending writes settle. */
export async function drainAuthorizationServer(authorizationServer: AuthorizationServer): Promise<void> {
  let reportedTimeout = false;
  for (;;) {
    try { await authorizationServer.close({ timeoutMs: DEMO_SHUTDOWN_TIMEOUT_MS }); return; }
    catch (error) {
      if (!(error instanceof ShutdownTimeoutError)) throw error;
      if (!reportedTimeout) {
        reportedTimeout = true;
        console.error('Shutdown is waiting for active OAuth writes to finish.');
      }
    }
  }
}

/** Stop accepting HTTP immediately and independently drain accepted core operations. */
export function createDemoShutdown(parameters: DemoShutdownParameters): DemoClose {
  let closing: Promise<void> | undefined;

  async function stopTransport(): Promise<void> { await parameters.stopTransport(); }
  async function drain(): Promise<void> {
    const results = await Promise.allSettled([stopTransport(), drainAuthorizationServer(parameters.authorizationServer)]);
    const errors: unknown[] = [];
    for (const result of results) if (result.status === 'rejected') errors.push(result.reason);
    if (errors.length) throw new AggregateError(errors, 'Unable to stop the OAuth example cleanly');
  }
  function close(): Promise<void> { closing ??= drain(); return closing; }
  return close;
}

/** Keep signal handlers installed during draining so a second signal cannot cut off a write. */
export function installShutdownSignals(close: DemoClose): RemoveSignalHandlers {
  function remove(): void {
    process.removeListener('SIGTERM', shutdown);
    process.removeListener('SIGINT', shutdown);
  }
  function stopped(): void { remove(); }
  function failed(error: unknown): void {
    console.error('Unable to stop the OAuth example:', error instanceof Error ? error.message : 'Unknown failure');
    process.exitCode = 1;
    remove();
  }
  function shutdown(): void { void close().then(stopped, failed); }
  process.on('SIGTERM', shutdown);
  process.on('SIGINT', shutdown);
  return remove;
}

/** Preserve the startup error while also reporting any failed resource cleanup. */
export async function rethrowAfterCleanup(error: unknown, close: DemoClose): Promise<never> {
  try { await close(); }
  catch (cleanupError) { throw new AggregateError([error, cleanupError], 'OAuth example startup and cleanup failed'); }
  throw error;
}
