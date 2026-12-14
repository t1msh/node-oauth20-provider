import type { AuthorizationServer, OperationContext, RequestContext } from 'oauth20-provider';

/** Endpoints that share raw POST form parsing and client authentication. */
export type FormEndpoint = 'deviceAuthorization' | 'token' | 'revoke' | 'introspect';

export interface HttpRuntimeOptions<Request> {
  readonly server: AuthorizationServer;
  readonly timeoutMs: number;
  readonly getContext: ((request: Request, operation: OperationContext) =>
    RequestContext | Promise<RequestContext>) | undefined;
}

export interface RequestLifecycle {
  dispose(): void;
}

export interface DisconnectEvents {
  once(event: 'disconnect', listener: () => void): unknown;
  removeListener(event: 'disconnect', listener: () => void): unknown;
}
