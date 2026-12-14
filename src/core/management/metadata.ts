import { DEVICE_GRANT } from '../device/constants.ts';
import { response } from '../../protocol/response.ts';
import type { ServerConfiguration } from '../runtime/contracts.ts';
import type { HttpResponse } from '../types.ts';
import { CLIENT_METHODS, CONFIDENTIAL_METHODS } from './constants.ts';

/** Only enabled capabilities are advertised. Public discovery is independent of storage health. */
export function metadataResponse(config: ServerConfiguration): HttpResponse {
  const { issuer, endpoints } = config;
  if (!issuer) return response(404, {});
  const origin = new URL(issuer).origin;
  const grants = ['client_credentials'];
  if (config.authorization) grants.push('authorization_code');
  if (config.device) grants.push(DEVICE_GRANT);
  if (config.refresh) grants.push('refresh_token');
  return response(200, {
    issuer,
    ...(endpoints.deviceAuthorization ? { device_authorization_endpoint: origin + endpoints.deviceAuthorization } : {}),
    ...(config.dpop ? { dpop_signing_alg_values_supported: Object.freeze(['ES256']) } : {}),
    token_endpoint: origin + endpoints.token,
    grant_types_supported: Object.freeze(grants),
    response_types_supported: Object.freeze(config.authorization ? ['code'] : []),
    response_modes_supported: Object.freeze(config.authorization ? ['query'] : []),
    token_endpoint_auth_methods_supported: config.authorization || config.device ? CLIENT_METHODS : CONFIDENTIAL_METHODS,
    ...(endpoints.authorization ? {
      authorization_endpoint: origin + endpoints.authorization,
      authorization_response_iss_parameter_supported: true,
      code_challenge_methods_supported: Object.freeze(['S256']),
    } : {}),
    ...(endpoints.revocation ? {
      revocation_endpoint: origin + endpoints.revocation,
      revocation_endpoint_auth_methods_supported: config.authorization || config.device ? CLIENT_METHODS : CONFIDENTIAL_METHODS,
    } : {}),
    ...(endpoints.introspection ? {
      introspection_endpoint: origin + endpoints.introspection,
      introspection_endpoint_auth_methods_supported: CONFIDENTIAL_METHODS,
    } : {}),
  });
}
