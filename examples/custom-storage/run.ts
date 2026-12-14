import assert from 'node:assert/strict';
import { createAuthorizationServer } from 'oauth20-provider';
import type { Client } from 'oauth20-provider';
import { testStorageAdapter } from 'oauth20-provider/testing';
import { createDemoBackend } from './backend.ts';
import { createCustomStore } from './store.ts';

function createStore() {
  return createCustomStore(createDemoBackend());
}

await testStorageAdapter({ createStore, capabilities: ['accessToken'] });

// An isolated service client exercises the public API without a network listener.
const client: Client = {
  id: 'demo', type: 'confidential', authenticationMethods: ['client_secret_basic'],
  grantTypes: ['client_credentials'], scopes: ['read'],
};
const core = createAuthorizationServer({
  store: createStore(),
  resource: 'urn:demo',
  clients: { async findClient(id) { return id === client.id ? client : null; } },
  async authenticateClient(_client, secret) { return secret === 'example-only'; },
});
try {
  const issued = await core.token({
    method: 'POST',
    headers: {
      authorization: 'Basic ' + Buffer.from('demo:example-only').toString('base64'),
      'content-type': 'application/x-www-form-urlencoded',
    },
    body: 'grant_type=client_credentials&scope=read',
  });
  assert.equal(issued.status, 200);
  const auth = await core.authenticate({
    headers: { authorization: 'Bearer ' + issued.body.access_token }, requiredScopes: ['read'],
  });
  assert.equal(auth.clientId, client.id);
  console.log('Custom access-token store passed the contract and client credentials checks.');
} finally { await core.close(); }
