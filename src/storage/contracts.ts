export type * from './extensions.ts';
import type { OperationContext } from '../core/contracts/context.ts';

/** Immutable transaction version plus an authoritative check time. */
export interface CompleteAuthorizationTransactionInput {
  readonly transactionHash: string;
  readonly version: string;
  readonly now: number;
  readonly code?: AuthorizationCodeRecord;
  /** Shared consent and code stores must compare this revision under the same write lock. */
  readonly expectedConsentVersion?: string;
}
export interface RedeemAuthorizationCodeInput {
  readonly codeHash: string;
  readonly version: string;
  readonly now: number;
  readonly accessToken: AccessTokenRecord;
  readonly refreshToken?: RefreshTokenRecord;
}
export interface RotateRefreshTokenInput {
  readonly tokenHash: string;
  readonly version: string;
  readonly now: number;
  readonly accessToken: AccessTokenRecord;
  readonly refreshToken: RefreshTokenRecord;
}
export interface ConsentKey {
  readonly issuer?: string;
  readonly subjectId: string;
  readonly clientId: string;
  readonly tenantId?: string;
  readonly resource: string;
}
export type CredentialRedemptionResult = 'issued' | 'invalid' | 'reused';

export interface AccessTokenRecord {
  readonly dpopJkt?: string;
  readonly issuer?: string;
  readonly tokenHash: string;
  readonly grantId: string;
  readonly clientId: string;
  readonly subjectId?: string;
  readonly tenantId?: string;
  readonly scopes: readonly string[];
  readonly resource: string;
  /** Epoch milliseconds. */
  readonly issuedAt: number;
  readonly expiresAt: number;
}

/** Access-token-only contract; code/refresh grants require the atomic extensions below. */
export interface AccessTokenStore {
  /** Required when the public revocation endpoint is enabled. */
  revokeGrant?(grant: GrantKey, operation?: OperationContext): Promise<void>;
  init?(operation?: OperationContext): Promise<void>;
  saveAccessToken(record: AccessTokenRecord, operation?: OperationContext): Promise<void>;
  findAccessToken(tokenHash: string, operation?: OperationContext): Promise<AccessTokenRecord | null>;
  close?(operation?: OperationContext): Promise<void>;
}

export interface AuthorizationTransaction {
  readonly resources?: readonly string[];
  readonly dpopJkt?: string;
  readonly issuer?: string;
  readonly transactionHash: string;
  readonly version: string;
  readonly csrfHash: string;
  readonly sessionHash: string;
  readonly subjectId: string;
  readonly clientId: string;
  readonly tenantId?: string;
  readonly scopes: readonly string[];
  readonly resource: string;
  readonly redirectUri: string;
  readonly state?: string;
  readonly codeChallenge: string;
  readonly issuedAt: number;
  readonly expiresAt: number;
}

export interface AuthorizationCodeRecord {
  readonly resources?: readonly string[];
  readonly dpopJkt?: string;
  readonly issuer?: string;
  readonly codeHash: string;
  /** Immutable binding version; consumption must not change this value. */
  readonly version: string;
  readonly grantId: string;
  readonly clientId: string;
  readonly subjectId: string;
  readonly tenantId?: string;
  readonly scopes: readonly string[];
  readonly resource: string;
  readonly redirectUri: string;
  readonly codeChallenge: string;
  readonly issuedAt: number;
  readonly expiresAt: number;
}

/** Operations below must be atomic across all server instances sharing a store. */
export interface AuthorizationCodeStore extends AccessTokenStore {
  saveAuthorizationTransaction(record: AuthorizationTransaction, operation?: OperationContext): Promise<void>;
  findAuthorizationTransaction(transactionHash: string, operation?: OperationContext): Promise<AuthorizationTransaction | null>;
  /** Consume once and optionally save the code in the SAME transaction. Denial has no code. */
  completeAuthorizationTransaction(input: CompleteAuthorizationTransactionInput, operation?: OperationContext): Promise<boolean>;
  /** Retain consumed bindings for replay detection, at least until linked tokens expire. */
  findAuthorizationCode(codeHash: string, operation?: OperationContext): Promise<AuthorizationCodeRecord | null>;
  /** Consume+save token atomically; reuse revokes prior tokens for this code's grant. */
  redeemAuthorizationCode(input: RedeemAuthorizationCodeInput, operation?: OperationContext): Promise<CredentialRedemptionResult>;
}

export interface RefreshTokenRecord {
  readonly resources?: readonly string[];
  readonly dpopJkt?: string;
  readonly issuer?: string;
  readonly tokenHash: string;
  readonly version: string;
  /** One grant identifies one session/device refresh family. */
  readonly grantId: string;
  readonly clientId: string;
  readonly subjectId: string;
  readonly tenantId?: string;
  /** Original refresh authority, unchanged by rotation (RFC 6749 §6). */
  readonly scopes: readonly string[];
  readonly resource: string;
  readonly issuedAt: number;
  readonly expiresAt: number;
  /** Absolute family deadline; never extended by rotation. */
  readonly familyExpiresAt: number;
}

export interface GrantKey {
  readonly issuer?: string;
  readonly grantId: string;
  readonly clientId: string;
  readonly tenantId?: string;
}

/** Storage capability needed by the client-facing revocation endpoint. */
export interface RevocableTokenStore extends AccessTokenStore {
  revokeGrant(grant: GrantKey, operation?: OperationContext): Promise<void>;
}

export interface RefreshTokenStore extends AuthorizationCodeStore {
  /** Management lookup excludes consumed tokens and revoked grants in one snapshot. */
  findActiveRefreshToken?(tokenHash: string, operation?: OperationContext): Promise<RefreshTokenRecord | null>;
  /** Consumed records must remain available for replay detection. */
  findRefreshToken(tokenHash: string, operation?: OperationContext): Promise<RefreshTokenRecord | null>;
  /** Atomic consume old + save successor + save access; reused commits grant revocation. */
  rotateRefreshToken(input: RotateRefreshTokenInput, operation?: OperationContext): Promise<CredentialRedemptionResult>;
  revokeGrant(grant: GrantKey, operation?: OperationContext): Promise<void>;
}

/** Separate live lookup from retained replay evidence. The core checks expiry. */
export interface ManagedRefreshTokenStore extends RefreshTokenStore {
  findActiveRefreshToken(tokenHash: string, operation?: OperationContext): Promise<RefreshTokenRecord | null>;
}

export interface ConsentRecord {
  readonly issuer?: string;
  readonly subjectId: string;
  readonly clientId: string;
  readonly tenantId?: string;
  readonly resource: string;
  readonly scopes: readonly string[];
  readonly expiresAt: number;
  readonly revokedAt?: number;
  /** Adapter-generated revision. Replace on every write, including revocation. */
  readonly version?: string;
}

export interface ConsentStore {
  findConsent(key: ConsentKey, operation?: OperationContext): Promise<ConsentRecord | null>;
  saveConsent(record: ConsentRecord, operation?: OperationContext): Promise<void>;
}
