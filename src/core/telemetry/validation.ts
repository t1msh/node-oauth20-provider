import type { AuditEvent } from '../types.ts';
import { MAX_TIMEOUT_MS } from '../constants.ts';
import { duration, eventName, grantType, identifier, operation, ownData, reason, timestamp } from './fields.ts';

/** Log only recognized names and safe timestamps, never an arbitrary caller object. */
export function sanitized(event: AuditEvent): AuditEvent | undefined {
  const name = eventName(ownData(event, 'name'));
  const issuedAt = timestamp(ownData(event, 'timestamp'));
  if (name === undefined || issuedAt === undefined) return undefined;
  const safeGrantType = grantType(ownData(event, 'grantType'));
  const safeOperation = operation(ownData(event, 'operation'));
  const clientId = identifier(ownData(event, 'clientId'));
  const grantId = identifier(ownData(event, 'grantId'));
  const requestId = identifier(ownData(event, 'requestId'));
  const safeReason = reason(ownData(event, 'reason'));
  const durationMs = duration(ownData(event, 'durationMs'));
  return Object.freeze({
    name,
    timestamp: issuedAt,
    ...(safeGrantType === undefined ? {} : { grantType: safeGrantType }),
    ...(safeOperation === undefined ? {} : { operation: safeOperation }),
    ...(clientId === undefined ? {} : { clientId }),
    ...(grantId === undefined ? {} : { grantId }),
    ...(requestId === undefined ? {} : { requestId }),
    ...(safeReason === undefined ? {} : { reason: safeReason }),
    ...(durationMs === undefined ? {} : { durationMs }),
  });
}

/** Invalid delays must fail at configuration time instead of being clamped by the runtime. */
export function assertTelemetryTimeout(timeoutMs: number): void {
  if (!Number.isSafeInteger(timeoutMs) || timeoutMs <= 0 || timeoutMs > MAX_TIMEOUT_MS) {
    throw new TypeError('Invalid telemetry timeout');
  }
}

/** Capture valid callbacks once; their later mutation must not alter delivery semantics. */
export function assertTelemetryCallbacks(deliver: unknown, onError: unknown): void {
  if (typeof deliver !== 'function' || (onError !== undefined && typeof onError !== 'function')) {
    throw new TypeError('Invalid telemetry callbacks');
  }
}
