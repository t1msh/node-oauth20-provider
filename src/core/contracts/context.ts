
export type ContextValue = string | number | boolean | null | readonly ContextValue[]
  | { readonly [key: string]: ContextValue };

export interface OperationOptions {
  readonly signal?: AbortSignal;
  /** Can shorten the server's configured time budget. */
  readonly timeoutMs?: number;
}

/** Cooperative cancellation contract; mutations must check this inside their transaction. */
export interface OperationContext {
  readonly signal: AbortSignal;
  /** Real wall-clock deadline, independent of the token TTL clock. */
  readonly deadlineAt: number;
  throwIfAborted(): void;
}

export type OperationName = 'ready' | 'deviceAuthorization' | 'verifyDevice' | 'decideDevice' | 'token' | 'authenticate' | 'authorize' | 'decide' | 'revoke' | 'introspect' | 'close';

/** Supplied by the host application, never inferred from untrusted headers. */
export interface RequestContext {
  readonly requestId?: string;
  readonly tenantId?: string;
  /** Host-validated metadata, copied/frozen; never persisted or logged automatically. */
  readonly attributes?: Readonly<Record<string, ContextValue>>;
}
