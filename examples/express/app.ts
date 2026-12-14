import { createHash, timingSafeEqual } from 'node:crypto';
import express from 'express';
import { createAuthorizationServer } from 'oauth20-provider';
import type { Client } from 'oauth20-provider';
import { createExpressMiddleware } from 'oauth20-provider/express';
import { createMemoryStore } from 'oauth20-provider/memory';
import { createSqliteStore } from 'oauth20-provider/sqlite';
import { installAuthorizationExample } from './authorization.ts';
import { managementOptions } from '../shared/authorization-server.ts';

/** Demonstration only: supply credentials explicitly and use durable storage in production. */
export async function createDemoApp() {
  const clientId = process.env.DEMO_CLIENT_ID;
  const clientSecret = process.env.DEMO_CLIENT_SECRET;
  const userPassword = process.env.DEMO_USER_PASSWORD;
  const redirectUri = process.env.DEMO_REDIRECT_URI ?? 'http://127.0.0.1:3000/callback';
  if (!clientId || !clientSecret) {
    throw new Error('Set DEMO_CLIENT_ID and DEMO_CLIENT_SECRET to run the example');
  }
  const expectedSecret = createHash('sha256').update(clientSecret).digest();
  const client: Client = {
    id: clientId,
    type: 'confidential',
    grantTypes: ['client_credentials', 'authorization_code', 'refresh_token'],
    authenticationMethods: ['client_secret_basic'],
    scopes: ['read'],
    defaultScopes: ['read'],
    redirectUris: [redirectUri],
  };
  const publicClient: Client = {
    ...client, id: clientId + '-public', type: 'public',
    grantTypes: ['authorization_code', 'refresh_token'], authenticationMethods: ['none'],
  };
  const store = process.env.OAUTH_SQLITE_PATH
    ? createSqliteStore({ filename: process.env.OAUTH_SQLITE_PATH }) : createMemoryStore();
  const authorizationServer = createAuthorizationServer({
    store,
    ...managementOptions(client.id),
    clients: { async findClient(id) { return id === client.id ? client : id === publicClient.id ? publicClient : null; } },
    async authenticateClient(_client, secret) {
      return timingSafeEqual(createHash('sha256').update(secret).digest(), expectedSecret);
    },
    resource: 'urn:example:api',
    authorization: {},
    refresh: {},
  });
  await authorizationServer.ready();

  const app = express();
  app.disable('x-powered-by');
  const oauth = createExpressMiddleware(authorizationServer);
  const { endpoints } = authorizationServer;
  app.all(endpoints.token, oauth.token);
  if (endpoints.metadata) app.get(endpoints.metadata, oauth.metadata);
  if (endpoints.revocation) app.post(endpoints.revocation, oauth.revoke);
  if (endpoints.introspection) app.post(endpoints.introspection, oauth.introspect);
  app.get('/resource', oauth.bearer({ scopes: ['read'] }), (_request, response) => {
    response.json({ message: 'Authorized', clientId: response.locals.oauth.clientId,
      subjectId: response.locals.oauth.subjectId });
  });
  const sessions = installAuthorizationExample(app, oauth, userPassword);
  return { app, authorizationServer: {
    ...authorizationServer,
    async close(options?: Parameters<typeof authorizationServer.close>[0]) {
      sessions.close(); await authorizationServer.close(options);
    },
  } };
}
