import assert from 'node:assert/strict';
import { createAuthorizationServer } from 'oauth20-provider';
import { createMemoryStore } from 'oauth20-provider/memory';
import { createFetchAdapter } from 'oauth20-provider/fetch';
import { createPostgresStore, POSTGRES_SCHEMA } from 'oauth20-provider/postgres';
import { createRedisStore } from 'oauth20-provider/redis';
import type { ManagedRefreshTokenStore } from 'oauth20-provider/storage';
import { testStorageAdapter } from 'oauth20-provider/testing';

// The package imports and declarations work without framework or database drivers.
assert.match(POSTGRES_SCHEMA, /CREATE TABLE/);
const stores = [
  createPostgresStore({ pool: { async connect() { throw new Error('No database'); } } }),
  createRedisStore({ client: { async sendCommand() { throw new Error('No database'); } } }),
] satisfies ManagedRefreshTokenStore[];
for (const store of stores) {
  await assert.rejects(store.init(), /No database/);
  await store.close();
}
const server = createAuthorizationServer({
  resource: 'urn:core-only', store: createMemoryStore(),
  clients: { async findClient() { return null; } },
  async authenticateClient() { return false; },
});
await server.ready();
const oauth = createFetchAdapter(server);
const response = await oauth.fetch(new Request('https://auth.example/token', {
  method: 'POST', body: new URLSearchParams({ grant_type: 'client_credentials' }),
}));
assert.equal((await response.json() as { error: string }).error, 'invalid_client');
assert.equal((await server.token({ method: 'POST', headers: {
  'content-type': 'application/x-www-form-urlencoded',
}, body: 'grant_type=client_credentials' })).body.error, 'invalid_client');
await server.close();
await testStorageAdapter({
  createStore: createMemoryStore,
  capabilities: ['accessToken', 'authorizationCode', 'refreshToken'],
});
