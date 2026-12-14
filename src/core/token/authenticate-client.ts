import { OAuthError } from '../errors.ts';
import { clientSnapshot, credentials } from '../internal.ts';
import { validateClientIdentity } from './validation.ts';
import type { Client } from '../types.ts';
import type { ClientAuthenticationParameters } from './contracts.ts';

/** The endpoint must explicitly permit identification of public clients by client_id. */
function isPublicAuthentication(input: ClientAuthenticationParameters): boolean {
  return input.allowPublic && input.authorizationHeader === undefined && !input.parameters.has('client_secret');
}
/** Public clients must explicitly register the none authentication method. */
function validatePublicAuthentication(client: Client): void {
  if (client.type !== 'public' || !client.authenticationMethods.includes('none')) throw new OAuthError('invalid_client');
}

export async function authenticateRegisteredClient(input: ClientAuthenticationParameters): Promise<Client> {
  const { options, context, parameters, authorizationHeader } = input;
  if (isPublicAuthentication(input)) {
    const id = parameters.get('client_id');
    if (!id) throw new OAuthError('invalid_client');
    const found = await options.clients.findClient(id, context);
    validateClientIdentity(found, id, context);
    const client = clientSnapshot(found);
    validatePublicAuthentication(client);
    return client;
  }

  const authentication = credentials(parameters, authorizationHeader);
  const found = await options.clients.findClient(authentication.id, context);
  validateClientIdentity(found, authentication.id, context);
  const client = clientSnapshot(found);
  validateConfidentialAuthentication(client, authentication.method);
  const valid = await options.authenticateClient(client, authentication.secret, context);
  validateClientSecret(valid);
  return client;
}

/** Confidential clients must use an authentication method in their registration. */
function validateConfidentialAuthentication(client: Client, method: string): void {
  if (client.type !== 'confidential' || !client.authenticationMethods.includes(method as Client['authenticationMethods'][number])) {
    throw new OAuthError('invalid_client');
  }
}
/** Only an explicit true from the secret verifier authenticates the client. */
function validateClientSecret(valid: boolean): void {
  if (valid !== true) throw new OAuthError('invalid_client');
}
