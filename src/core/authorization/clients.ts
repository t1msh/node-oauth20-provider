import { validateGrant } from '../resources.ts';
import { OAuthError } from '../errors.ts';
import { clientSnapshot, scopes } from '../internal.ts';
import type { AuthorizationTransaction, Client, RequestContext } from '../types.ts';
import type { AuthorizationDependencies, AuthorizationPolicyInput, AuthorizationPolicyParameters } from './contracts.ts';
import { AUTHORIZATION_GRANT_TYPE } from './constants.ts';
import { validateAuthorizationRedirect } from './redirect.ts';
import { validateAuthorizationGrant, validateAuthorizationScopes } from './validation.ts';

/** Repository results must belong to the requested client and trusted tenant. */
export async function findAuthorizationClient(
  dependencies: AuthorizationDependencies, clientId: string, context: RequestContext,
): Promise<Client> {
  const found = await dependencies.clients.findClient(clientId, context);
  if (!found || found.id !== clientId || found.tenantId !== context.tenantId) throw new OAuthError('invalid_client');
  return clientSnapshot(found);
}

export function authorizationPolicyInput(parameters: AuthorizationPolicyParameters): AuthorizationPolicyInput {
  return Object.freeze({ ...parameters, grantType: AUTHORIZATION_GRANT_TYPE,
    scopes: Object.freeze([...parameters.scopes]) });
}

/** A policy can deny or narrow consent; it cannot add authority. */
export async function applyAuthorizationPolicy(
  dependencies: AuthorizationDependencies, input: AuthorizationPolicyInput,
): Promise<AuthorizationPolicyInput> {
  if (!dependencies.policy?.authorizeAuthorizationCode) return input;
  const decision = await dependencies.policy.authorizeAuthorizationCode(input);
  if (decision.scopes === undefined) return input;
  const narrowed = scopes(decision.scopes);
  for (const scope of narrowed) if (!input.scopes.includes(scope)) throw new TypeError('Policy widened scopes');
  return authorizationPolicyInput({ client: input.client, subjectId: input.subjectId,
    scopes: narrowed, resource: input.resource, ...(input.resources ? { resources: input.resources } : {}), context: input.context });
}

/** Registration can change while consent or other I/O is pending. */
export async function validateCurrentAuthorizationClient(dependencies: AuthorizationDependencies,
  transaction: AuthorizationTransaction, context: RequestContext,
): Promise<Client> {
  const client = await findAuthorizationClient(dependencies, transaction.clientId, context);
  validateAuthorizationRedirect(transaction.redirectUri, client);
  validateAuthorizationGrant(client);
  validateGrant(transaction, dependencies, client);
  validateAuthorizationScopes(transaction.scopes, client.scopes);
  return client;
}
