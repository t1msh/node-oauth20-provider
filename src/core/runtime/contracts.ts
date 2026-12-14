import type { DeviceConfiguration } from '../device/configuration.ts';
import type { DPoPConfiguration } from '../dpop/configuration.ts';
import type { storageOperations } from '../dependencies/storage-operations.ts';
import type { OperationRunner } from '../operation.ts';
import type { TelemetryEmitter } from '../telemetry.ts';
import type { AuthorizationFlow } from '../authorization.ts';
import type { RefreshFlow } from '../refresh.ts';
import type { AuthorizationConfiguration } from '../authorization/contracts.ts';
import type { RefreshConfiguration } from '../refresh/contracts.ts';
import type { ServerEndpoints } from '../contracts/server.ts';
import type { AccessTokenRecord, AuditEvent, AuthorizationServerOptions, OperationName, OperationOptions, PolicyInput, RequestContext } from '../types.ts';

export interface ServerConfiguration {
  readonly issuer: string | undefined;
  readonly dpop: DPoPConfiguration | undefined;
  readonly device: DeviceConfiguration | undefined;
  readonly endpoints: ServerEndpoints;
  readonly introspectionClients: readonly string[];
  readonly resource: string;
  readonly resources: readonly string[];
  readonly accessTokenTtlSeconds: number;
  readonly maxAccessTokenTtlSeconds: number;
  readonly operationTimeoutMs: number;
  readonly shutdownTimeoutMs: number;
  readonly authorization?: AuthorizationConfiguration;
  readonly refresh?: RefreshConfiguration;
}
export interface ServerClock {
  now(): number;
  observedTime(): number | undefined;
  timestamp(): number;
}
export interface IssuedAccessToken {
  readonly token: string;
  readonly record: AccessTokenRecord;
  readonly startedAt: number;
}
export interface FlowRuntime {
  readonly authorization: AuthorizationFlow | undefined;
  readonly refresh: RefreshFlow | undefined;
  makeToken(input: PolicyInput, grantId?: string): Promise<IssuedAccessToken>;
  emitToken(input: PolicyInput, issuedAt: number): void;
}
export interface OperationInput extends OperationOptions {
  readonly context?: RequestContext;
}
export interface RequestExecution extends RuntimeParameters {
  readonly storage: ReturnType<typeof storageOperations>;
  readonly context: RequestContext;
  readonly scope: OperationRunner;
}
export interface HandlerParameters<TRequest> {
  readonly request: TRequest;
  readonly execution: RequestExecution;
}
export interface OperationHandler<TRequest, TResult> {
  (parameters: HandlerParameters<TRequest>): Promise<TResult>;
}
export interface RunOperationParameters<TRequest, TResult> {
  readonly name: OperationName;
  readonly request: TRequest;
  readonly handler: OperationHandler<TRequest, TResult>;
}
export interface RuntimeParameters {
  readonly options: AuthorizationServerOptions;
  readonly configuration: ServerConfiguration;
  readonly clock: ServerClock;
  readonly telemetry: TelemetryEmitter;
}
export interface AuditEventEmitter {
  (event: AuditEvent): void;
}
export interface FailureEventParameters {
  readonly name: OperationName;
  readonly scope: OperationRunner;
  readonly emit: AuditEventEmitter;
  readonly clock: ServerClock;
}
export interface RequestEmitterParameters {
  readonly context: RequestContext;
  readonly telemetry: TelemetryEmitter;
}
export interface ShutdownWaitParameters {
  readonly drain: Promise<void>;
  readonly timeoutMs: number;
  onTimeout(): void;
}
