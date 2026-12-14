import { createHash, timingSafeEqual } from 'node:crypto';
import { createAuthorizationServer } from 'oauth20-provider';
import type { AuthorizationServer, Client } from 'oauth20-provider';
import { createMemoryStore } from 'oauth20-provider/memory';
import { createSqliteStore } from 'oauth20-provider/sqlite';
import type { RevocableTokenStore } from 'oauth20-provider/storage';
import { DEMO_RESOURCE, DEMO_SCOPES, DEMO_SECRET_HASH_ALGORITHM } from './constants.ts';
import type { DemoConfiguration } from './contracts.ts';
import { drainAuthorizationServer, rethrowAfterCleanup } from './lifecycle.ts';

/** Credentials are explicit host configuration and never appear in example output. */
export function readDemoConfiguration(): DemoConfiguration {
  const clientId = process.env.DEMO_CLIENT_ID;
  const clientSecret = process.env.DEMO_CLIENT_SECRET;
  if (!clientId || !clientSecret) throw new Error('Set DEMO_CLIENT_ID and DEMO_CLIENT_SECRET to run the example');
  const sqlitePath = process.env.OAUTH_SQLITE_PATH;
  return { clientId, clientSecret, ...(sqlitePath ? { sqlitePath } : {}) };
}

function createDemoStore(configuration: DemoConfiguration): RevocableTokenStore {
  return configuration.sqlitePath === undefined
    ? createMemoryStore() : createSqliteStore({ filename: configuration.sqlitePath });
}

/** One confidential service client demonstrates the Client Credentials grant. */
export async function createDemoAuthorizationServer(
  configuration: DemoConfiguration = readDemoConfiguration(),
): Promise<AuthorizationServer> {
  const expectedSecret = createHash(DEMO_SECRET_HASH_ALGORITHM).update(configuration.clientSecret).digest();
  const client: Client = {
    id: configuration.clientId, type: 'confidential', grantTypes: ['client_credentials'],
    authenticationMethods: ['client_secret_basic'], scopes: DEMO_SCOPES, defaultScopes: DEMO_SCOPES,
  };

  async function findClient(id: string): Promise<Client | null> { return id === client.id ? client : null; }
  async function authenticateClient(_client: Client, secret: string): Promise<boolean> {
    const actualSecret = createHash(DEMO_SECRET_HASH_ALGORITHM).update(secret).digest();
    return timingSafeEqual(actualSecret, expectedSecret);
  }

  const authorizationServer = createAuthorizationServer({ store: createDemoStore(configuration),
    ...managementOptions(client.id),
    clients: { findClient }, authenticateClient, resource: DEMO_RESOURCE });
  function cleanup(): Promise<void> { return drainAuthorizationServer(authorizationServer); }
  try { await authorizationServer.ready(); return authorizationServer; }
  catch (error) { return rethrowAfterCleanup(error, cleanup); }
}

/** The demo client also acts as the local resource service. Deployments use a dedicated client. */
export function managementOptions(clientId: string) {
  const issuer = process.env.DEMO_ISSUER;
  return {
    ...(issuer ? { issuer } : {}),
    revocation: true,
    introspection: { clientIds: [clientId] },
    endpointPaths: { authorization: '/authorize', token: '/token', revocation: '/revoke', introspection: '/introspect' },
  };
}
