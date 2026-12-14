import type { OperationRunner } from '../operation.ts';
import type { AuditEvent, AuthorizationServerOptions, OperationName } from '../types.ts';

export interface DependencyAuditEmitter {
  (event: AuditEvent): void;
}
export interface DependencyTimestamp {
  (): number;
}
export interface OperationBindings {
  readonly scope: OperationRunner;
  readonly operation: OperationName;
  readonly emit: DependencyAuditEmitter;
  readonly timestamp: DependencyTimestamp;
}
export interface DependencyBindingParameters extends OperationBindings {
  readonly options: AuthorizationServerOptions;
}
export interface PolicyScopeDecision {
  readonly scopes?: readonly string[];
}
