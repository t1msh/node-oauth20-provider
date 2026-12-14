import type { AuditEvent } from '../types.ts';

export interface TelemetryEmitter {
  emit(event: AuditEvent): void;
}

export interface DeliveryState {
  settled: boolean;
  timer: ReturnType<typeof setTimeout> | undefined;
}
