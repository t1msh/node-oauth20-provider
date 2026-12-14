import type { IssuedAccessToken } from '../runtime/contracts.ts';
import type {
  AccessTokenRecord, Client, HttpResponse, PolicyInput, RefreshTokenRecord, RefreshTokenStore,
  RequestContext, ServerPolicy,
} from '../types.ts';

export interface RefreshPair {
  readonly token: string;
  readonly record: RefreshTokenRecord;
}

export interface RefreshFlowHelpers {
  now(): number;
  makeToken(input: PolicyInput, grantId?: string): Promise<IssuedAccessToken>;
  emitToken(input: PolicyInput, issuedAt: number): void;
}

export interface RefreshConfiguration {
  readonly issuer?: string;
  readonly familyTtl: number;
  readonly tokenTtl: number;
}

export interface RefreshDependencies {
  readonly resources: readonly string[];
  readonly dpopJkt?: string;
  readonly store: RefreshTokenStore;
  readonly policy?: ServerPolicy;
  readonly resource: string;
  readonly configuration: RefreshConfiguration;
  readonly helpers: RefreshFlowHelpers;
}

export interface RefreshFlow {
  initial(input: PolicyInput, accessToken: AccessTokenRecord): RefreshPair | undefined;
  redeem(client: Client, params: URLSearchParams, context: RequestContext): Promise<HttpResponse>;
}

export interface RefreshPolicyParameters {
  readonly resource: string;
  readonly client: Client;
  readonly record: RefreshTokenRecord;
  readonly scopes: readonly string[];
  readonly context: RequestContext;
}

export interface RefreshPolicyInput extends PolicyInput {
  readonly grantType: 'refresh_token';
  readonly subjectId: string;
}

export interface RefreshExchangeRequest {
  readonly client: Client;
  readonly params: URLSearchParams;
  readonly context: RequestContext;
}
