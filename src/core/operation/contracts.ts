import type { OperationCancelledError, OperationTimeoutError } from '../errors.ts';
import type { OperationContext } from '../types.ts';

export interface OperationAction<T> {
  (): T | Promise<T>;
}

export interface OperationRunner {
  readonly context: OperationContext;
  read<T>(action: OperationAction<T>): Promise<T>;
  write<T>(action: OperationAction<T>): Promise<T>;
  abort(): void;
  dispose(): void;
  durationMs(): number;
}

export type CancellationReason = OperationCancelledError | OperationTimeoutError;

export interface OperationState {
  readonly startedAt: number;
  readonly expiresAt: number;
  readonly controller: AbortController;
  readonly external: AbortSignal | undefined;
  reason: CancellationReason | undefined;
  timer: ReturnType<typeof setTimeout> | undefined;
  disposed: boolean;
}

export interface ReadOperationParameters<T> {
  readonly context: OperationContext;
  readonly action: OperationAction<T>;
  cancellationReason(): CancellationReason;
}
