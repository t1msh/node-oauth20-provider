import type { Lifecycle, Request, RequestApplicationState, ResponseObject, ResponseToolkit, ServerRoute } from '@hapi/hapi';
import type { OperationRunner } from '../../../src/core/operation.ts';
import type {
  AuthContext, AuthorizationIdentity, ConsentChallenge, OperationContext, RequestContext,
} from '../../../src/core/types.ts';

export interface HapiOAuthAppState extends RequestApplicationState {
  oauth?: AuthContext;
}

export type HapiOAuthRequest = Request<{ RequestApp: HapiOAuthAppState }>;

export interface HapiContextProvider {
  (request: Request, operation?: OperationContext): RequestContext | Promise<RequestContext>;
}

export interface HapiAdapterOptions {
  /** Supply only application-validated context; request headers are not trusted automatically. */
  getContext?: HapiContextProvider;
  /** Shared host-hook/core deadline after Hapi payload buffering. Default 10 seconds. */
  operationTimeoutMs?: number;
}

export interface HapiRouteOptions {
  path?: string;
}

export interface HapiBearerOptions {
  publicOrigin?: string;
  scopes?: readonly string[];
  resource?: string;
}

export interface HapiIdentityProvider {
  (request: Request, operation?: OperationContext): AuthorizationIdentity | null | Promise<AuthorizationIdentity | null>;
}

export type HapiConsentValue = ResponseObject | string | object | null;

export interface HapiAuthorizationOptions extends HapiRouteOptions {
  /** The host owns browser authentication and session binding. */
  getIdentity: HapiIdentityProvider;
  /** Return a native response or HTML/JSON payload; its final outcome is awaited. */
  renderConsent(challenge: ConsentChallenge, request: Request, h: ResponseToolkit,
    operation?: OperationContext): HapiConsentValue | Promise<HapiConsentValue>;
}

export interface HapiDecisionOptions extends HapiRouteOptions {
  getIdentity: HapiIdentityProvider;
}

export interface HapiAdapter {
  metadata(options?: HapiRouteOptions): ServerRoute;
  revoke(options?: HapiRouteOptions): ServerRoute;
  introspect(options?: HapiRouteOptions): ServerRoute;
  deviceAuthorization(options?: HapiRouteOptions): ServerRoute;
  token(options?: HapiRouteOptions): ServerRoute;
  authorization(options: HapiAuthorizationOptions): ServerRoute;
  decision(options: HapiDecisionOptions): ServerRoute;
  bearer(options?: HapiBearerOptions): Lifecycle.Method;
}

export interface HapiOperation {
  (scope: OperationRunner): Promise<Lifecycle.ReturnValueTypes>;
}

export interface HapiDispatchParameters {
  readonly request: Request;
  readonly h: ResponseToolkit;
  readonly endpoint: 'token' | 'resource';
  readonly operation: HapiOperation;
}
