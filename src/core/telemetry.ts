import { DEFAULT_TELEMETRY_TIMEOUT_MS } from './constants.ts';
import type { AuditEvent, AuditEventName, ServerLogger, TelemetryFailure } from './types.ts';
import type { DeliveryState, TelemetryEmitter } from './telemetry/contracts.ts';
import { assertTelemetryCallbacks, assertTelemetryTimeout, sanitized } from './telemetry/validation.ts';

export type { TelemetryEmitter } from './telemetry/contracts.ts';

function ignoreDeliveryError(): void {}
function ignoreEvent(_event: AuditEvent): void {}

/** Best-effort delivery never joins an authorization operation or its shutdown drain. */
export function createTelemetry(logger?: ServerLogger): TelemetryEmitter {
  if (!logger) return { emit: ignoreEvent };
  const timeoutMs = logger.timeoutMs ?? DEFAULT_TELEMETRY_TIMEOUT_MS;
  const deliver = logger.event;
  const onError = logger.onError;
  assertTelemetryTimeout(timeoutMs);
  assertTelemetryCallbacks(deliver, onError);

  function reportFailure(eventName: AuditEventName, reason: TelemetryFailure['reason']): void {
    if (!onError) return;
    const failure: TelemetryFailure = Object.freeze({ eventName, reason, timestamp: Date.now() });
    function notifyHost(): void | Promise<void> { return onError!.call(logger, failure); }
    // A failing diagnostics callback cannot recurse into delivery or reject a grant.
    void Promise.resolve().then(notifyHost).catch(ignoreDeliveryError);
  }

  function emit(event: AuditEvent): void {
    let payload: AuditEvent | undefined;
    try { payload = sanitized(event); } catch { return; }
    if (!payload) return;
    const safe = payload;
    const state: DeliveryState = { settled: false, timer: undefined };

    function deliveryExpired(): void {
      if (state.settled) return;
      state.settled = true;
      reportFailure(safe.name, 'delivery_timeout');
    }
    function invokeLogger(): void | Promise<void> { return deliver.call(logger, safe); }
    function deliverySucceeded(): void {
      state.settled = true;
      clearTimeout(state.timer);
    }
    function deliveryFailed(): void {
      clearTimeout(state.timer);
      if (state.settled) return;
      state.settled = true;
      reportFailure(safe.name, 'delivery_failed');
    }

    state.timer = setTimeout(deliveryExpired, timeoutMs);
    state.timer.unref();
    void Promise.resolve().then(invokeLogger).then(deliverySucceeded, deliveryFailed);
  }

  return { emit };
}
