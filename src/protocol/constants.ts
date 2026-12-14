import type { OAuthErrorCode } from '../core/errors.ts';

export const FORM_CONTENT_TYPE_PATTERN = /^[ \t]*application\/x-www-form-urlencoded(?:[ \t]*;[ \t]*charset[ \t]*=[ \t]*(?:utf-8|"utf-8"))?[ \t]*$/i;
export const MAX_FORM_BODY_BYTES = 16_384;
export const FORM_SPACE_PATTERN = /\+/g;
export const SCOPE_LIST_PATTERN = /^[\x21\x23-\x5B\x5D-\x7E]+(?: [\x21\x23-\x5B\x5D-\x7E]+)*$/;
export const JSON_HEADERS = Object.freeze({
  'Content-Type': 'application/json', 'Cache-Control': 'no-store', Pragma: 'no-cache',
});
export const ERROR_DESCRIPTIONS: Readonly<Record<OAuthErrorCode, string>> = Object.freeze({
  invalid_target: 'The requested resource is not available.',
  invalid_dpop_proof: 'The proof of possession is invalid.',
  authorization_pending: 'The device is awaiting approval.',
  slow_down: 'Increase the polling interval by five seconds.',
  expired_token: 'The device code has expired.',
  invalid_request: 'The request is malformed.', invalid_client: 'Client authentication failed.',
  unauthorized_client: 'The client is not allowed to use this grant.',
  unsupported_grant_type: 'The grant type is not supported.', invalid_scope: 'The requested scope is not allowed.',
  unsupported_response_type: 'The response type is not supported.', invalid_grant: 'The authorization grant is invalid or expired.',
  access_denied: 'Access was denied.', server_error: 'The server could not complete the request.',
  invalid_token: 'The access token is invalid or expired.', insufficient_scope: 'The access token has insufficient scope.',
});
