import type { AuditEvent, AuditEventName } from '../types.ts';
import { MAX_IDENTIFIER_LENGTH } from '../constants.ts';
import {
  AUDIT_EVENT_NAMES, AUDIT_GRANT_TYPES, AUDIT_IDENTIFIER_CONTROL_PATTERN,
  AUDIT_OPERATION_NAMES, AUDIT_REASONS,
} from './constants.ts';

/** Observing an event must never execute caller-provided getters. */
export function ownData(value: object, key: string): unknown {
  const descriptor = Object.getOwnPropertyDescriptor(value, key);
  return descriptor && 'value' in descriptor ? descriptor.value : undefined;
}

/** Only documented event names can reach the host logger. */
export function eventName(value: unknown): AuditEventName | undefined {
  return typeof value === 'string' && AUDIT_EVENT_NAMES.has(value as AuditEventName)
    ? value as AuditEventName : undefined;
}

/** Event time is an absolute, finite millisecond timestamp. */
export function timestamp(value: unknown): number | undefined {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0 ? value : undefined;
}

/** Bound log identifiers and exclude characters that could forge log entries. */
export function identifier(value: unknown): string | undefined {
  return typeof value === 'string' && value.length > 0 && value.length <= MAX_IDENTIFIER_LENGTH
    && !AUDIT_IDENTIFIER_CONTROL_PATTERN.test(value) ? value : undefined;
}

/** Operational reasons are static codes; arbitrary error messages never reach logs. */
export function reason(value: unknown): string | undefined {
  if (value === undefined) return undefined;
  return typeof value === 'string' && AUDIT_REASONS.has(value) ? value : 'internal_error';
}

/** Unsupported grants are omitted instead of extending the audit vocabulary. */
export function grantType(value: unknown): AuditEvent['grantType'] {
  return typeof value === 'string' && AUDIT_GRANT_TYPES.has(value)
    ? value as NonNullable<AuditEvent['grantType']> : undefined;
}

/** Only public server operations can label an audit event. */
export function operation(value: unknown): AuditEvent['operation'] {
  return typeof value === 'string' && AUDIT_OPERATION_NAMES.has(value)
    ? value as NonNullable<AuditEvent['operation']> : undefined;
}

/** Durations measure elapsed time and cannot be negative or non-finite. */
export function duration(value: unknown): number | undefined {
  return typeof value === 'number' && Number.isFinite(value) && value >= 0 ? value : undefined;
}
