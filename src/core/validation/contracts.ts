import type { ClientAuthenticationMethod } from '../types.ts';

export interface ClientCredentials {
  readonly id: string;
  readonly secret: string;
  readonly method: ClientAuthenticationMethod;
}

export interface ContextCloneState {
  nodes: number;
  bytes: number;
  readonly visiting: Set<object>;
}
