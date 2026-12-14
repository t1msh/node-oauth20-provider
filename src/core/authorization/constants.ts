export const AUTHORIZATION_GRANT_TYPE = 'authorization_code';
export const AUTHORIZATION_RESPONSE_TYPE = 'code';
export const PKCE_METHOD = 'S256';
export const SUBJECT_ID_MAX_LENGTH = 256;
export const SESSION_ID_MAX_LENGTH = 4096;
export { MILLISECONDS_PER_SECOND } from '../constants.ts';
export const LOOPBACK_HOSTS = new Set(['127.0.0.1', '[::1]']);
export const DECISION_FIELDS = new Set(['transaction_id', 'csrf_token', 'decision']);
export const DECISIONS = new Set(['approve', 'deny']);
export const RESPONSE_FIELDS = ['code', 'error', 'error_description', 'state', 'iss'] as const;
export const BASE64URL_PATTERN = /^[A-Za-z0-9_-]+$/;
export const VERIFIER_PATTERN = /^[A-Za-z0-9._~-]+$/;
export const IDENTITY_CONTROL_CHARACTERS = /[\r\n\0]/;
export const AUTHORIZATION_REQUIRED_STORE_METHODS = [
  'saveAuthorizationTransaction', 'findAuthorizationTransaction', 'completeAuthorizationTransaction',
  'findAuthorizationCode', 'redeemAuthorizationCode',
] as const;
