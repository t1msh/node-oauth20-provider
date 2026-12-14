import { acceptsAccessScheme } from '../dpop/configuration.ts';
import { proofHeader, verifyProof } from '../dpop/proof.ts';
import { OAuthError, MissingCredentialsError, DPoPResourceError } from '../errors.ts';
import { hash, scopes } from '../internal.ts';
import { header } from '../../protocol/request.ts';
import { ACCESS_TOKEN_QUERY_PARAMETER, BEARER_AUTHENTICATION_PATTERN, DPOP_AUTHENTICATION_PATTERN } from './constants.ts';
import { requireAccessToken, validateRequiredScopes, validateTokenLifetime,
  validateTokenResource, validateTokenTenant } from './validation.ts';
import type { AuthContext, BearerRequest } from '../types.ts';
import type { HandlerParameters } from '../runtime/contracts.ts';

/** URL credentials can leak through logs/history and must not authenticate a resource. */
function validateCredentialTransport(query: string | undefined): void {
  if (query && new URLSearchParams(query).has(ACCESS_TOKEN_QUERY_PARAMETER)) throw new OAuthError('invalid_request');
}
/** Bearer headers must contain one syntactically valid opaque credential. */
function parseBearerCredential(authorization: string | undefined): string {
  if (authorization === undefined) throw new MissingCredentialsError();
  const match = BEARER_AUTHENTICATION_PATTERN.exec(authorization);
  if (!match?.[1]) throw new OAuthError('invalid_request');
  return match[1];
}

export async function authenticateBearer({ request, execution }: HandlerParameters<BearerRequest>): Promise<AuthContext> {
  validateCredentialTransport(request.query);
  const authorization = header(request.headers, 'authorization');
  const bound = authorization && DPOP_AUTHENTICATION_PATTERN.exec(authorization)?.[1];
  if (!acceptsAccessScheme(execution.configuration.dpop, !!bound)) {
    if (bound) throw new OAuthError('invalid_request');
    throw new DPoPResourceError('invalid_token');
  }
  try {
    return await authenticateCredential({ request, execution }, bound || parseBearerCredential(authorization), !!bound);
  } catch (error) {
    if (bound && error instanceof OAuthError) throw new DPoPResourceError(error.code);
    throw error;
  }
}

async function authenticateCredential({ request, execution }: HandlerParameters<BearerRequest>,
  credential: string, bound: boolean): Promise<AuthContext> {
  const tokenHash = hash(credential);
  const record = await execution.options.store.findAccessToken(tokenHash);
  const currentTime = execution.clock.now();
  requireAccessToken(record, tokenHash);
  if (record.issuer !== execution.configuration.issuer) throw new OAuthError('invalid_token');
  validateTokenTenant(record, execution.context);
  validateTokenResource(record, request.resource ?? execution.configuration.resource);
  validateTokenLifetime(record, currentTime);
  if (!execution.configuration.resources.includes(record.resource)) throw new OAuthError('invalid_token');
  // Never downgrade a sender-constrained credential to Bearer.
  if (bound !== (record.dpopJkt !== undefined)) throw new OAuthError('invalid_token');
  if (bound) {
    const raw = proofHeader(request.headers);
    if (!raw || !request.method || !request.url || !record.dpopJkt) throw new OAuthError('invalid_dpop_proof');
    await verifyProof(execution, raw, { method: request.method, url: request.url, access: { token: credential, jkt: record.dpopJkt } });
    validateTokenLifetime(record, execution.clock.now());
  }
  const allowed = scopes(record.scopes);
  validateRequiredScopes(allowed, scopes(request.requiredScopes ?? []));
  return Object.freeze({ grantId: record.grantId, clientId: record.clientId, scopes: allowed,
    ...(record.dpopJkt ? { dpopJkt: record.dpopJkt } : {}),
    ...(record.issuer === undefined ? {} : { issuer: record.issuer }),
    resource: record.resource, expiresAt: record.expiresAt,
    ...(record.subjectId === undefined ? {} : { subjectId: record.subjectId }),
    ...(record.tenantId === undefined ? {} : { tenantId: record.tenantId }) });
}
