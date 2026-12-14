import type { NextFunction, Request, RequestHandler, Response } from 'express';
import type { OperationRunner } from '../../../src/core/operation.ts';
import type {
  AuthContext, AuthorizationIdentity, ConsentChallenge,
  OperationContext, RequestContext,
} from '../../../src/core/types.ts';

/** The successful Bearer result belongs to this response/request only. */
export interface OAuthLocals {
  oauth?: AuthContext;
}

export interface ContextProvider {
  (request: Request, operation?: OperationContext): RequestContext | Promise<RequestContext>;
}

export interface ExpressMiddlewareOptions {
  /** Values must come from application-controlled, trusted context. */
  getContext?: ContextProvider;
  /** Total adapter hook/core budget, independent of token TTL. Default 10 seconds. */
  operationTimeoutMs?: number;
}

export interface BearerMiddlewareOptions {
  publicOrigin?: string;
  scopes?: readonly string[];
  resource?: string;
}

export interface AuthorizationMiddlewareOptions {
  /** The host owns login; never derive this identity from OAuth query/body. */
  getIdentity(request: Request, operation?: OperationContext): AuthorizationIdentity | null | Promise<AuthorizationIdentity | null>;
  renderConsent(challenge: ConsentChallenge, request: Request, response: Response, operation?: OperationContext): void | Promise<void>;
}

export type DecisionMiddlewareOptions = Pick<AuthorizationMiddlewareOptions, 'getIdentity'>;

export interface ExpressMiddleware {
  metadata: RequestHandler;
  revoke: RequestHandler;
  introspect: RequestHandler;
  deviceAuthorization: RequestHandler;
  token: RequestHandler;
  bearer(options?: BearerMiddlewareOptions): RequestHandler;
  authorization(options: AuthorizationMiddlewareOptions): RequestHandler;
  decision(options: DecisionMiddlewareOptions): RequestHandler;
}

export interface AdapterOperation {
  (scope: OperationRunner): Promise<void>;
}

export interface DispatchParameters {
  readonly request: Request;
  readonly response: Response;
  readonly next: NextFunction;
  readonly operation: AdapterOperation;
}
