import { OAuthError, OperationCancelledError, OperationTimeoutError } from '../errors.ts';
import type { AuditEvent, HttpResponse } from '../types.ts';
import type { AuditEventEmitter, FailureEventParameters, RequestEmitterParameters } from './contracts.ts';

export function createRequestEmitter({ context, telemetry }: RequestEmitterParameters): AuditEventEmitter {
  function emit(event: AuditEvent): void {
    telemetry.emit({ ...event, ...(context.requestId === undefined ? {} : { requestId: context.requestId }) });
  }
  return emit;
}

/** Error messages and abort reasons never become observable event payloads. */
export function reportOperationFailure(error: unknown, parameters: FailureEventParameters): void {
  const { name, scope, emit, clock } = parameters;
  let reason = error instanceof OperationTimeoutError ? 'timeout'
    : error instanceof OperationCancelledError ? 'cancelled'
      : error instanceof OAuthError ? error.code : 'internal_error';
  try { scope.context.throwIfAborted(); }
  catch (aborted) { reason = aborted instanceof OperationTimeoutError ? 'timeout' : 'cancelled'; }
  const base = { operation: name, reason, timestamp: clock.timestamp(), durationMs: scope.durationMs() };
  if (reason === 'timeout' || reason === 'cancelled') {
    emit({ ...base, name: reason === 'timeout' ? 'operation_timed_out' : 'operation_cancelled' });
  }
  if (name === 'ready' || name === 'close') return;
  const event = name === 'authorize' || name === 'decide' ? 'authorization_denied' : 'token_rejected';
  emit({ ...base, name: event });
}

/** Authorization errors can be returned in a validated redirect rather than thrown. */
export function reportResponseFailure(value: unknown, parameters: FailureEventParameters): void {
  if (!value || typeof value !== 'object' || !('status' in value) || !('headers' in value) || !('body' in value)) return;
  const http = value as HttpResponse;
  const code = http.body.error ?? (http.headers.Location ? new URL(http.headers.Location).searchParams.get('error') : null);
  if (code) reportOperationFailure(new OAuthError(code as import('../errors.ts').OAuthErrorCode), parameters);
}
