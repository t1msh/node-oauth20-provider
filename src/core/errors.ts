export type OAuthErrorCode = 'invalid_request' | 'invalid_client' | 'unauthorized_client'
  | 'unsupported_grant_type' | 'unsupported_response_type' | 'invalid_grant' | 'invalid_scope' | 'access_denied' | 'server_error'
  | 'invalid_target' | 'invalid_dpop_proof' | 'authorization_pending' | 'slow_down' | 'expired_token'
  | 'invalid_token' | 'insufficient_scope';

/** Only library-defined codes/descriptions cross the HTTP boundary. */
export class OAuthError extends Error {
  readonly code: OAuthErrorCode;
  constructor(code: OAuthErrorCode) {
    super(code);
    this.name = 'OAuthError';
    this.code = code;
  }
}

export class DPoPResourceError extends OAuthError {}

export class MissingCredentialsError extends OAuthError {
  constructor() { super('invalid_token'); }
}
export class OperationTimeoutError extends Error {
  constructor() { super('Operation deadline exceeded'); this.name = 'OperationTimeoutError'; }
}
export class OperationCancelledError extends Error {
  constructor() { super('Operation cancelled'); this.name = 'OperationCancelledError'; }
}
export class ShutdownTimeoutError extends Error {
  constructor() { super('Shutdown deadline exceeded; resources are still draining'); this.name = 'ShutdownTimeoutError'; }
}
