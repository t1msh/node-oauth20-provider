import { OAuthError, MissingCredentialsError, DPoPResourceError } from '../core/errors.ts';
import type { OAuthErrorCode } from '../core/errors.ts';
import type { HttpResponse } from '../core/types.ts';
import { ERROR_DESCRIPTIONS, JSON_HEADERS } from './constants.ts';

export type ErrorEndpoint = 'token' | 'resource';

export function response(status: number, body: Readonly<Record<string, unknown>>, extra: Readonly<Record<string, string>> = {}): HttpResponse {
  return Object.freeze({ status, headers: Object.freeze({ ...JSON_HEADERS, ...extra }), body: Object.freeze({ ...body }) });
}

function resourceErrorResponse(error: unknown, code: OAuthErrorCode): HttpResponse {
  if (error instanceof DPoPResourceError && code !== 'server_error') {
    const status = code === 'insufficient_scope' ? 403 : code === 'invalid_request' ? 400 : 401;
    return response(status, { error: code, error_description: ERROR_DESCRIPTIONS[code] },
      { 'WWW-Authenticate': `DPoP error="${code}", algs="ES256"` });
  }
  if (error instanceof MissingCredentialsError) return response(401, {}, { 'WWW-Authenticate': 'Bearer' });
  if (code === 'invalid_token' || code === 'insufficient_scope' || code === 'invalid_request') {
    const status = code === 'insufficient_scope' ? 403 : code === 'invalid_token' ? 401 : 400;
    return response(status, { error: code, error_description: ERROR_DESCRIPTIONS[code] },
      { 'WWW-Authenticate': `Bearer error="${code}"` });
  }
  return response(500, { error: 'server_error', error_description: ERROR_DESCRIPTIONS.server_error });
}

function tokenErrorResponse(code: OAuthErrorCode, basic: boolean): HttpResponse {
  // Resource-server errors have no meaning at the token endpoint.
  if (code === 'invalid_token' || code === 'insufficient_scope') return response(500, { error: 'server_error' });
  const status = code === 'server_error' ? 500 : code === 'invalid_client' && basic ? 401 : 400;
  return response(status, { error: code, error_description: ERROR_DESCRIPTIONS[code] },
    code === 'invalid_client' && basic ? { 'WWW-Authenticate': 'Basic realm="token"' } : {});
}

export function errorResponse(error: unknown, endpoint: ErrorEndpoint, basic = false): HttpResponse {
  // Never serialize arbitrary Error.message, cause, stack, or adapter properties.
  const code = error instanceof OAuthError ? error.code : 'server_error';
  if (!Object.hasOwn(ERROR_DESCRIPTIONS, code)) return response(500, { error: 'server_error' });
  return endpoint === 'resource' ? resourceErrorResponse(error, code) : tokenErrorResponse(code, basic);
}
