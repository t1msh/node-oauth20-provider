import type { RequestLifecycle } from '../shared/contracts.ts';
import type { FastifyPluginAsync, FastifyReply, FastifyRequest, preHandlerAsyncHookHandler } from 'fastify';
import type {
  AuthContext, AuthorizationIdentity, ConsentChallenge, OperationContext, RequestContext,
} from 'oauth20-provider';
import type { OperationRunner } from '../../../src/core/operation.ts';

declare module 'fastify' {
  interface FastifyRequest {
    /** Immutable, request-local result of a successful OAuth Bearer hook. */
    readonly oauth?: AuthContext;
  }
}

export interface FastifyContextProvider {
  (request: FastifyRequest, operation?: OperationContext): RequestContext | Promise<RequestContext>;
}

export interface FastifyAuthorizationOptions {
  /** The host authenticates the browser session independently of OAuth input. */
  getIdentity(request: FastifyRequest, operation?: OperationContext): AuthorizationIdentity | null | Promise<AuthorizationIdentity | null>;
  /** Rendering can write bytes, so its actual outcome is awaited through a write barrier. */
  renderConsent(challenge: ConsentChallenge, request: FastifyRequest, reply: FastifyReply,
    operation?: OperationContext): void | Promise<void>;
}

export interface FastifyAdapterOptions {
  readonly tokenPath?: string;
  readonly authorizationPath?: string;
  readonly decisionPath?: string;
  readonly authorization?: FastifyAuthorizationOptions;
  /** Read trusted application state rather than accepting context from untrusted headers. */
  readonly getContext?: FastifyContextProvider;
  /** Total parser, host hook and core budget. Defaults to 10 seconds. */
  readonly operationTimeoutMs?: number;
}

export interface FastifyBearerOptions {
  readonly publicOrigin?: string;
  readonly scopes?: readonly string[];
  readonly resource?: string;
}

export interface FastifyAdapter {
  /** Register this plugin normally to preserve Fastify's parser encapsulation. */
  readonly plugin: FastifyPluginAsync;
  bearer(options?: FastifyBearerOptions): preHandlerAsyncHookHandler;
}

export interface AdapterAction {
  (scope: OperationRunner): Promise<void>;
}

export interface FastifyOAuthHandler {
  (request: FastifyRequest, reply: FastifyReply): Promise<void>;
}

export interface RequestOperation {
  readonly scope: OperationRunner;
  readonly lifecycle: RequestLifecycle;
  readonly abortListener: () => void;
  running: boolean;
}
