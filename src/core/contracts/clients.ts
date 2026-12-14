import type { OperationContext, RequestContext } from './context.ts';

export type ClientAuthenticationMethod = 'client_secret_basic' | 'client_secret_post' | 'none';

export interface Client {
  readonly id: string;
  readonly type: 'confidential' | 'public';
  readonly tenantId?: string;
  readonly grantTypes: readonly string[];
  readonly scopes: readonly string[];
  readonly defaultScopes?: readonly string[];
  readonly authenticationMethods: readonly ClientAuthenticationMethod[];
  /** Audiences allowed for issuance and introspection. Omission permits only the server default. */
  readonly resources?: readonly string[];
  readonly requireDPoP?: boolean;
  readonly redirectUris?: readonly string[];
}

export interface ClientRepository {
  findClient(id: string, context: RequestContext, operation?: OperationContext): Promise<Client | null>;
}
