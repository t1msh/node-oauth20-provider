import assert from 'node:assert/strict';
import { createAuthorizationServer } from 'oauth20-provider';
import type { Client } from 'oauth20-provider';
import { createFetchAdapter } from 'oauth20-provider/fetch';
import { createMemoryStore } from 'oauth20-provider/memory';

const client: Client = {
  id: 'demo', type: 'confidential', authenticationMethods: ['client_secret_basic'],
  grantTypes: ['client_credentials'], scopes: ['read'],
};
const core = createAuthorizationServer({
  issuer: 'https://auth.example', resource: 'urn:demo', store: createMemoryStore(),
  clients: { async findClient(id) { return id === client.id ? client : null; } },
  async authenticateClient(_client, candidate) { return candidate === 'example-only'; },
});
const oauth = createFetchAdapter(core);

// A Fetch-compatible host can use this handler directly, e.g. Bun.serve({ fetch: handle }).
async function handle(request: Request): Promise<Response> {
  if (new URL(request.url).pathname !== '/resource') return oauth.fetch(request);
  const auth = await oauth.authenticate(request, { scopes: ['read'] });
  if (auth instanceof Response) return auth;
  return Response.json({ clientId: auth.clientId });
}

// Exercise both routes locally, without binding a network port.
try {
  await core.ready();
  const issued = await handle(new Request('https://auth.example/token', {
    method: 'POST',
    headers: { authorization: 'Basic ' + Buffer.from('demo:example-only').toString('base64') },
    body: new URLSearchParams({ grant_type: 'client_credentials', scope: 'read' }),
  }));
  assert.equal(issued.status, 200);
  const token = await issued.json() as { access_token: string };
  const response = await handle(new Request('https://auth.example/resource', {
    headers: { authorization: 'Bearer ' + token.access_token },
  }));
  assert.equal(response.status, 200);
  assert.deepEqual(await response.json(), { clientId: 'demo' });
  console.log('Fetch client credentials and protected resource checks passed.');
} finally { await core.close(); }
