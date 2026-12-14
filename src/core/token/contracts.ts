import type { AuthorizationServerOptions, Client, RequestContext } from '../types.ts';
import type { FlowRuntime, ServerClock } from '../runtime/contracts.ts';

export interface ClientAuthenticationParameters {
  readonly parameters: URLSearchParams;
  readonly context: RequestContext;
  readonly authorizationHeader: string | undefined;
  readonly allowPublic: boolean;
  readonly options: AuthorizationServerOptions;
}
export interface ClientScopeParameters {
  readonly client: Client;
  readonly requested: readonly string[] | undefined;
  readonly context: RequestContext;
  readonly resource: string;
  readonly options: AuthorizationServerOptions;
}
export interface ClientCredentialsParameters extends ClientScopeParameters {
  readonly flows: FlowRuntime;
  readonly clock: ServerClock;
}
