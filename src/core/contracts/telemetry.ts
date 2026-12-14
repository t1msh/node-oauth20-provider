import type { OperationName } from './context.ts';

export type AuditEventName = 'token_issued' | 'authorization_denied' | 'token_rejected'
  | 'refresh_reuse_detected' | 'authorization_code_reuse_detected' | 'grant_revoked'
  | 'storage_failed' | 'operation_timed_out' | 'operation_cancelled' | 'shutdown_timed_out';

export interface AuditEvent {
  readonly name: AuditEventName;
  readonly grantType?: import('./policy.ts').PolicyInput['grantType'];
  readonly operation?: OperationName;
  readonly clientId?: string;
  readonly grantId?: string;
  readonly requestId?: string;
  readonly reason?: string;
  readonly durationMs?: number;
  readonly timestamp: number;
}

export interface TelemetryFailure {
  readonly eventName: AuditEventName;
  readonly reason: 'delivery_failed' | 'delivery_timeout';
  readonly timestamp: number;
}

export interface ServerLogger {
  event(event: AuditEvent): void | Promise<void>;
  onError?(failure: TelemetryFailure): void | Promise<void>;
  readonly timeoutMs?: number;
}
