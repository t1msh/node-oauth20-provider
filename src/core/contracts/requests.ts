import type { OperationOptions, RequestContext } from './context.ts';
import type { HttpHeaders, HttpResponse } from './http.ts';
import type { AccessTokenRecord } from '../../storage/contracts.ts';

export interface AuthorizationIdentity {
  readonly subjectId: string;
  /** Opaque, unpredictable authenticated browser session ID, owned by the host. */
  readonly sessionId: string;
}

export interface DeviceVerificationRequest extends OperationOptions {
  readonly identity: AuthorizationIdentity;
  readonly userCode: string;
  readonly context?: RequestContext;
}

export interface DeviceDecisionRequest extends DeviceVerificationRequest {
  readonly confirmation: string;
  readonly decision: 'approve' | 'deny';
}

export interface AuthorizationRequest extends OperationOptions {
  readonly query: string;
  readonly identity: AuthorizationIdentity;
  readonly context?: RequestContext;
}

export interface AuthorizationDecisionRequest extends OperationOptions {
  readonly body: string;
  readonly identity: AuthorizationIdentity;
  readonly context?: RequestContext;
}

export interface ConsentChallenge {
  readonly kind: 'consent';
  readonly transactionId: string;
  readonly csrfToken: string;
  readonly clientId: string;
  readonly scopes: readonly string[];
  readonly resource: string;
  readonly resources?: readonly string[];
  readonly expiresAt: number;
}

export type AuthorizationResult = ConsentChallenge | HttpResponse;

export type AuthContext = Omit<AccessTokenRecord, 'tokenHash' | 'issuedAt'>;

export interface TokenRequest extends OperationOptions {
  readonly method: string;
  readonly headers: HttpHeaders;
  /** Raw application/x-www-form-urlencoded payload, preserving duplicates. */
  readonly body: string;
  readonly context?: RequestContext;
}

export interface BearerRequest extends OperationOptions {
  /** Actual method and trusted public URL of a DPoP-protected resource. */
  readonly method?: string;
  readonly url?: string;
  readonly headers: HttpHeaders;
  readonly query?: string;
  readonly requiredScopes?: readonly string[];
  readonly resource?: string;
  readonly context?: RequestContext;
}
