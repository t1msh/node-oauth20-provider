import type { OperationOptions } from './context.ts';
import type { HttpResponse } from './http.ts';
import type { AuthContext, AuthorizationRequest, AuthorizationResult, AuthorizationDecisionRequest, DeviceVerificationRequest, DeviceDecisionRequest, TokenRequest, BearerRequest } from './requests.ts';

export interface ShutdownOptions {
  readonly timeoutMs?: number;
}

export interface ServerEndpoints {
  readonly token: string;
  readonly deviceAuthorization?: string;
  readonly metadata?: string;
  readonly authorization?: string;
  readonly revocation?: string;
  readonly introspection?: string;
}

export interface AuthorizationServer {
  readonly issuer: string | undefined;
  readonly endpoints: ServerEndpoints;
  /** Public metadata is static and needs no storage connection. */
  metadata(): HttpResponse;
  revoke(request: TokenRequest): Promise<HttpResponse>;
  introspect(request: TokenRequest): Promise<HttpResponse>;
  ready(options?: OperationOptions): Promise<void>;
  /** Stops new operations, drains accepted operations, then closes the store. */
  close(options?: ShutdownOptions): Promise<void>;
  deviceAuthorization(request: TokenRequest): Promise<HttpResponse>;
  verifyDevice(request: DeviceVerificationRequest): Promise<HttpResponse>;
  decideDevice(request: DeviceDecisionRequest): Promise<HttpResponse>;
  token(request: TokenRequest): Promise<HttpResponse>;
  authenticate(request: BearerRequest): Promise<AuthContext>;
  resourceError(error: unknown): HttpResponse;
  authorize(request: AuthorizationRequest): Promise<AuthorizationResult>;
  decide(request: AuthorizationDecisionRequest): Promise<HttpResponse>;
}
