import { form, header } from '../../protocol/request.ts';
import { errorResponse, response } from '../../protocol/response.ts';
import { ERROR_DESCRIPTIONS } from '../../protocol/constants.ts';
import { validateFormContentType } from '../../protocol/validation.ts';
import { MILLISECONDS_PER_SECOND } from '../constants.ts';
import { OAuthError } from '../errors.ts';
import { authenticateRegisteredClient } from '../token/authenticate-client.ts';
import { validateTokenMethod } from '../token/validation.ts';
import type { HandlerParameters } from '../runtime/contracts.ts';
import type { GrantKey, HttpResponse, TokenRequest } from '../types.ts';
import { lookupForIntrospection, lookupForRevocation } from './lookup.ts';

type ManagementRequest = HandlerParameters<TokenRequest>;
type Endpoint = 'introspect' | 'revoke';

/** Authenticate and authorize the caller before looking up any submitted credential. */
async function authenticate({ request, execution }: ManagementRequest, endpoint: Endpoint) {
  validateTokenMethod(request.method);
  validateFormContentType(header(request.headers, 'content-type'));
  const parameters = form(request.body);
  const token = parameters.get('token');
  if (!token) throw new OAuthError('invalid_request');
  const client = await authenticateRegisteredClient({
    options: execution.options, context: execution.context, parameters,
    authorizationHeader: header(request.headers, 'authorization'),
    allowPublic: endpoint === 'revoke' && Boolean(execution.configuration.authorization || execution.configuration.device),
  });
  if (endpoint === 'introspect' && !execution.configuration.introspectionClients.includes(client.id)) {
    throw new OAuthError('invalid_client');
  }
  return { client, token, hint: parameters.get('token_type_hint') };
}

export async function handleIntrospection(input: ManagementRequest): Promise<HttpResponse> {
  const { client, token, hint } = await authenticate(input, 'introspect');
  const found = await lookupForIntrospection(input.execution, client, token, hint);
  if (!found) return response(200, { active: false });
  const { record, kind } = found;
  // Whitelist claims. Storage hashes, family identifiers and request attributes stay private.
  return response(200, {
    active: true,
    client_id: record.clientId,
    ...(record.subjectId === undefined ? {} : { sub: record.subjectId }),
    ...(record.issuer === undefined ? {} : { iss: record.issuer }),
    token_type: kind === 'access_token' ? (record.dpopJkt ? 'DPoP' : 'Bearer') : 'refresh_token',
    ...(record.dpopJkt ? { cnf: Object.freeze({ jkt: record.dpopJkt }) } : {}),
    ...(record.scopes.length ? { scope: record.scopes.join(' ') } : {}),
    aud: kind === 'refresh_token' && record.resources ? Object.freeze([...record.resources]) : record.resource,
    iat: Math.floor(record.issuedAt / MILLISECONDS_PER_SECOND),
    exp: Math.floor(record.expiresAt / MILLISECONDS_PER_SECOND),
  });
}

export async function handleRevocation(input: ManagementRequest): Promise<HttpResponse> {
  const { execution } = input;
  const { client, token, hint } = await authenticate(input, 'revoke');
  const found = await lookupForRevocation(execution, client, token, hint);
  // RFC 7009 gives unknown and already inactive tokens the same response as a successful revoke.
  if (!found) return response(200, {});
  const { record } = found;
  const key: GrantKey = {
    grantId: record.grantId, clientId: client.id,
    ...(record.tenantId === undefined ? {} : { tenantId: record.tenantId }),
    ...(record.issuer === undefined ? {} : { issuer: record.issuer }),
  };
  const timestamp = execution.clock.now();
  if (!execution.options.store.revokeGrant) throw new TypeError('Revocation requires store.revokeGrant');
  await execution.options.store.revokeGrant(key);
  execution.telemetry.emit({
    name: 'grant_revoked', operation: 'revoke', reason: 'client_revocation',
    grantId: key.grantId, clientId: client.id, timestamp, durationMs: execution.scope.durationMs(),
    ...(execution.context.requestId === undefined ? {} : { requestId: execution.context.requestId }),
  });
  return response(200, {});
}

export function managementError(error: unknown, endpoint: Endpoint): HttpResponse {
  if (error instanceof OAuthError && error.code === 'invalid_client') {
    return response(401, { error: 'invalid_client', error_description: ERROR_DESCRIPTIONS.invalid_client },
      { 'WWW-Authenticate': `Basic realm="${endpoint}"` });
  }
  return errorResponse(error, 'token');
}
