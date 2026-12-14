import type { AuditEventName } from '../types.ts';

export const AUDIT_EVENT_NAMES: ReadonlySet<AuditEventName> = new Set([
  'token_issued', 'authorization_denied', 'token_rejected', 'refresh_reuse_detected',
  'authorization_code_reuse_detected', 'grant_revoked', 'storage_failed',
  'operation_timed_out', 'operation_cancelled', 'shutdown_timed_out',
]);
export const AUDIT_GRANT_TYPES: ReadonlySet<string> = new Set(['client_credentials', 'authorization_code', 'refresh_token', 'urn:ietf:params:oauth:grant-type:device_code']);
export const AUDIT_OPERATION_NAMES: ReadonlySet<string> = new Set([
  'deviceAuthorization', 'verifyDevice', 'decideDevice', 'ready', 'token', 'authenticate', 'authorize', 'decide', 'revoke', 'introspect', 'close',
]);
export const AUDIT_REASONS: ReadonlySet<string> = new Set([
  'invalid_target', 'invalid_dpop_proof', 'authorization_pending', 'slow_down', 'expired_token',
  'invalid_request', 'invalid_client', 'unauthorized_client', 'unsupported_grant_type',
  'unsupported_response_type', 'invalid_grant', 'invalid_scope', 'access_denied',
  'server_error', 'invalid_token', 'insufficient_scope', 'timeout', 'cancelled',
  'internal_error', 'storage_error', 'shutdown_timeout', 'refresh_reuse', 'authorization_code_reuse', 'client_revocation',
]);
export const AUDIT_IDENTIFIER_CONTROL_PATTERN = /[\x00-\x1f\x7f-\x9f\u2028\u2029]/;
