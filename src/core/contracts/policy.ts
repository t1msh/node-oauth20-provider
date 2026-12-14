import type { Client } from './clients.ts';
import type { OperationContext, RequestContext } from './context.ts';

export interface PolicyInput {
  readonly client: Client;
  readonly grantType: 'client_credentials' | 'authorization_code' | 'refresh_token' | 'urn:ietf:params:oauth:grant-type:device_code';
  readonly subjectId?: string;
  readonly scopes: readonly string[];
  readonly resource: string;
  readonly resources?: readonly string[];
  readonly context: RequestContext;
  readonly operation?: OperationContext;
}

export interface ServerPolicy {
  /** May narrow scopes or reject with OAuthError('access_denied'). */
  authorizeClientCredentials?(input: PolicyInput): Promise<{ readonly scopes?: readonly string[] }>;
  authorizeAuthorizationCode?(input: PolicyInput): Promise<{ readonly scopes?: readonly string[] }>;
  authorizeDevice?(input: PolicyInput): Promise<{ readonly scopes?: readonly string[] }>;
  authorizeRefreshToken?(input: PolicyInput): Promise<{ readonly scopes?: readonly string[] }>;
  /** Seconds, always bounded by maxAccessTokenTtl. Never read from client input. */
  accessTokenLifetime?(input: PolicyInput): Promise<number>;
}
