import { randomInt, randomUUID } from 'node:crypto';
import { form, header, scopeList } from '../../protocol/request.ts';
import { response } from '../../protocol/response.ts';
import { validateFormContentType } from '../../protocol/validation.ts';
import { authorizationExpiry, generateAuthorizationSecret } from '../authorization/primitives.ts';
import { hash, scopes } from '../internal.ts';
import { OAuthError } from '../errors.ts';
import { tokenAudience } from '../resources.ts';
import { authenticateRegisteredClient } from '../token/authenticate-client.ts';
import { validateClientGrant, validateClientScopes, validateTokenMethod } from '../token/validation.ts';
import type { HandlerParameters } from '../runtime/contracts.ts';
import type { DeviceRecord, HttpResponse, TokenRequest } from '../types.ts';
import { CODE_ALPHABET, DEVICE_GRANT, MAX_ATTEMPTS } from './constants.ts';
import { deviceStorage } from './storage.ts';
import { userDigest } from './validation.ts';

function userCode(): string {
  let code = '';
  for (let index = 0; index < 8; index++) code += CODE_ALPHABET[randomInt(CODE_ALPHABET.length)];
  return code.slice(0, 4) + '-' + code.slice(4);
}

export async function startDevice({ request, execution }: HandlerParameters<TokenRequest>): Promise<HttpResponse> {
  const { options, context, configuration, clock } = execution;
  const config = configuration.device;
  if (!config) return response(404, {});
  validateTokenMethod(request.method);
  validateFormContentType(header(request.headers, 'content-type'));
  const parameters = form(request.body);
  const client = await authenticateRegisteredClient({ parameters, context, options, allowPublic: true,
    authorizationHeader: header(request.headers, 'authorization') });
  validateClientGrant(client, DEVICE_GRANT);
  if (client.requireDPoP && !configuration.dpop) throw new OAuthError('unauthorized_client');
  const resource = tokenAudience(parameters, configuration, client);
  const requested = scopes(parameters.has('scope') ? scopeList(parameters.get('scope')!) : client.defaultScopes ?? []);
  validateClientScopes(client, requested);
  const storage = deviceStorage(execution);
  for (let attempt = 0; attempt < MAX_ATTEMPTS; attempt++) {
    const device = generateAuthorizationSecret();
    const code = userCode();
    const issuedAt = clock.now();
    const record: DeviceRecord = Object.freeze({
      deviceHash: hash(device), userCodeHash: userDigest(code), version: randomUUID(),
      ...(configuration.issuer ? { issuer: configuration.issuer } : {}),
      ...(context.tenantId === undefined ? {} : { tenantId: context.tenantId }),
      clientId: client.id, scopes: requested, resource, issuedAt, expiresAt: authorizationExpiry(issuedAt, config.ttl),
      status: 'pending', intervalMs: config.interval * 1000, nextPollAt: issuedAt,
    });
    if (!await storage.save(record)) continue;
    const complete = new URL(config.verificationUri);
    complete.searchParams.set('user_code', code);
    const remaining = Math.ceil((record.expiresAt - clock.now()) / 1000);
    if (remaining <= 0) throw new OAuthError('expired_token');
    return response(200, { device_code: device, user_code: code, verification_uri: config.verificationUri,
      verification_uri_complete: complete.href, expires_in: remaining, interval: config.interval });
  }
  throw new OAuthError('server_error');
}
