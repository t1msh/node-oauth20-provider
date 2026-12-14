import type { Client } from '../types.ts';
import { scopes } from './scopes.ts';

/** Client repositories must return normalized registration records. */
function assertClientRecord(client: Client): void {
  if (!client.id || !['confidential', 'public'].includes(client.type)
    || !Array.isArray(client.grantTypes) || !Array.isArray(client.authenticationMethods)) {
    throw new TypeError('Invalid client record');
  }
}

/** Defaults cannot silently grant a permission outside the client's registration. */
function assertDefaultScopes(defaults: readonly string[], allowed: readonly string[]): void {
  for (const scope of defaults) {
    if (!allowed.includes(scope)) throw new TypeError('Invalid default scopes');
  }
}

/** Isolate each operation from later mutations of the repository's object. */
export function clientSnapshot(client: Client): Client {
  assertClientRecord(client);
  if (client.resources !== undefined && (!Array.isArray(client.resources)
    || client.resources.some(value => typeof value !== 'string'))) throw new TypeError('Invalid client resources');
  if (client.requireDPoP !== undefined && typeof client.requireDPoP !== 'boolean') throw new TypeError('Invalid DPoP policy');
  const allowed = scopes(client.scopes);
  const defaults = scopes(client.defaultScopes ?? []);
  assertDefaultScopes(defaults, allowed);
  return Object.freeze({
    id: client.id,
    type: client.type,
    ...(client.tenantId === undefined ? {} : { tenantId: client.tenantId }),
    ...(client.resources === undefined ? {} : { resources: Object.freeze([...client.resources]) }),
    ...(client.requireDPoP === undefined ? {} : { requireDPoP: client.requireDPoP }),
    grantTypes: Object.freeze([...client.grantTypes]),
    scopes: allowed,
    defaultScopes: defaults,
    authenticationMethods: Object.freeze([...client.authenticationMethods]),
    ...(client.redirectUris === undefined ? {} : { redirectUris: Object.freeze([...client.redirectUris]) }),
  });
}
