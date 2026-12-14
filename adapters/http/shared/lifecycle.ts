import type { IncomingMessage, ServerResponse } from 'node:http';
import type { OperationRunner } from '../../../src/core/operation.ts';
import type { DisconnectEvents, RequestLifecycle } from './contracts.ts';

/** Some runtimes omit disconnect events after buffering. The scope deadline still applies. */
export function observeRequestLifecycle(incoming: IncomingMessage, response: ServerResponse,
  scope: OperationRunner, events?: DisconnectEvents,
): RequestLifecycle {
  const socket = incoming.socket;
  function abort(): void { scope.abort(); }
  function disconnected(): void { if (!response.writableEnded) abort(); }
  function dispose(): void {
    events?.removeListener('disconnect', abort);
    incoming.removeListener('aborted', abort);
    response.removeListener('close', disconnected);
    socket?.removeListener('close', disconnected);
  }

  events?.once('disconnect', abort);
  incoming.once('aborted', abort);
  response.once('close', disconnected);
  socket?.once('close', disconnected);
  if (incoming.aborted || response.destroyed) abort();
  return { dispose };
}
