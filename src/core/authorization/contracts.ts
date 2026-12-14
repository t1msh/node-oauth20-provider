import type { RefreshPair } from '../refresh.ts';
import type { IssuedAccessToken } from '../runtime/contracts.ts';
import type {
  AccessTokenRecord, AuthorizationCodeStore, AuthorizationDecisionRequest,
  AuthorizationRequest, AuthorizationResult, AuthorizationTransaction, Client,
  ClientRepository, ConsentRecord, ConsentStore, HttpResponse, PolicyInput, RequestContext, ServerPolicy,
} from '../types.ts';

export interface AuthorizationFlowHelpers {
  now(): number;
  makeToken(input: PolicyInput, grantId?: string): Promise<IssuedAccessToken>;
  emitToken(input: PolicyInput, issuedAt: number): void;
  initialRefresh?(input: PolicyInput, accessToken: AccessTokenRecord): RefreshPair | undefined;
}

export interface AuthorizationConfiguration {
  readonly issuer?: string;
  readonly sharedConsent: boolean;
  readonly transactionTtl: number;
  readonly codeTtl: number;
  readonly consentTtl: number;
}

export interface AuthorizationDependencies {
  readonly resources: readonly string[];
  readonly dpopEnabled: boolean;
  readonly dpopJkt?: string;
  readonly store: AuthorizationCodeStore;
  readonly clients: ClientRepository;
  readonly policy?: ServerPolicy;
  readonly resource: string;
  readonly consentStore?: ConsentStore;
  readonly configuration: AuthorizationConfiguration;
  readonly helpers: AuthorizationFlowHelpers;
}

export interface AuthorizationFlow {
  authorize(request: AuthorizationRequest): Promise<AuthorizationResult>;
  decide(request: AuthorizationDecisionRequest): Promise<HttpResponse>;
  redeem(client: Client, params: URLSearchParams, context: RequestContext): Promise<HttpResponse>;
}

export interface RedirectTarget {
  readonly issuer?: string;
  readonly uri: string;
  readonly state?: string;
}

export interface AuthorizationPolicyParameters {
  readonly resources?: readonly string[];
  readonly client: Client;
  readonly subjectId: string;
  readonly scopes: readonly string[];
  readonly resource: string;
  readonly context: RequestContext;
}

export interface AuthorizationPolicyInput extends PolicyInput {
  readonly grantType: 'authorization_code';
  readonly subjectId: string;
}

export interface IssueCodeParameters {
  readonly transaction: AuthorizationTransaction;
  readonly rememberConsent: boolean;
  readonly savedConsent?: ConsentRecord;
}

export interface CodeExchangeParameters {
  readonly code: string;
  readonly redirectUri: string;
  readonly verifier: string;
}

export interface AuthorizationRequestTarget {
  readonly clientId: string;
  readonly redirectUri: string;
}

export interface AuthorizationExchangeRequest {
  readonly client: Client;
  readonly params: URLSearchParams;
  readonly context: RequestContext;
}

export interface ExpiringAuthorizationRecord {
  readonly issuedAt: number;
  readonly expiresAt: number;
}
