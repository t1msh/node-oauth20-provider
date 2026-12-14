import type { AuthContext, AuthorizationIdentity, ConsentChallenge, OperationContext, RequestContext } from 'oauth20-provider';

export interface FetchAuthorizationOptions {
  /** Resolve the authenticated session from trusted application state. */
  getIdentity(request: Request, operation: OperationContext): AuthorizationIdentity | null | Promise<AuthorizationIdentity | null>;
  renderConsent(challenge: ConsentChallenge, request: Request, operation: OperationContext): Response | Promise<Response>;
  /** Host-owned form action. Defaults to /decision. */
  readonly decisionPath?: string;
}

export interface FetchAdapterOptions {
  readonly authorization?: FetchAuthorizationOptions;
  readonly operationTimeoutMs?: number;
  getContext?(request: Request, operation: OperationContext): RequestContext | Promise<RequestContext>;
}

export interface FetchBearerOptions {
  readonly publicOrigin?: string;
  readonly scopes?: readonly string[];
  readonly resource?: string;
}

export interface FetchAdapter {
  /** Pass directly to a Fetch-compatible HTTP server. Unknown paths return 404. */
  fetch(request: Request): Promise<Response>;
  /** Return this Response on failure, otherwise use the immutable request-local context. */
  authenticate(request: Request, options?: FetchBearerOptions): Promise<AuthContext | Response>;
}
