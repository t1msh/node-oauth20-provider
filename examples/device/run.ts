import assert from 'node:assert/strict';
import { createAuthorizationServer } from 'oauth20-provider';
import type { Client } from 'oauth20-provider';
import { createMemoryStore } from 'oauth20-provider/memory';
import { createFetchAdapter } from 'oauth20-provider/fetch';
import { proof } from './proof.ts';

const issuer = 'https://auth.example';
const api = 'https://api.example/orders';
const grant = 'urn:ietf:params:oauth:grant-type:device_code';
const client: Client = {
  id: 'terminal', type: 'public', authenticationMethods: ['none'], grantTypes: [grant, 'refresh_token'],
  scopes: ['read'], resources: [api], requireDPoP: true,
};
const core = createAuthorizationServer({
  issuer, resource: 'urn:default', resources: [api], store: createMemoryStore(),
  device: { verificationUri: issuer + '/activate' }, dpop: {}, refresh: {},
  clients: { async findClient(id) { return id === client.id ? client : null; } },
  async authenticateClient() { return false; },
});
const oauth = createFetchAdapter(core);

// Simulate the authenticated host's review page and a separate, explicit approval.
async function confirmOnHost(userCode: string): Promise<void> {
  const identity = { subjectId: 'demo-user', sessionId: 'demo-session' };
  const page = await core.verifyDevice({ identity, userCode });
  assert.equal(page.status, 200);
  assert.equal(page.body.client_id, client.id);
  assert.equal(page.body.resource, api);
  assert.equal(page.body.scope, 'read');
  const confirmation = page.body.confirmation;
  assert.ok(typeof confirmation === 'string');
  const decision = await core.decideDevice({ identity, userCode, confirmation, decision: 'approve' });
  assert.equal(decision.status, 200);
}

// In-process example. A polling client waits the advertised interval between requests.
try {
  const response = await oauth.fetch(new Request(issuer + core.endpoints.deviceAuthorization, {
    method: 'POST', body: new URLSearchParams({ client_id: client.id, scope: 'read', resource: api }),
  }));
  assert.equal(response.status, 200);
  const codes = await response.json() as { device_code: string; user_code: string };
  await confirmOnHost(codes.user_code);

  const endpoint = issuer + core.endpoints.token;
  const result = await oauth.fetch(new Request(endpoint, { method: 'POST', headers: { DPoP: proof('POST', endpoint) },
    body: new URLSearchParams({ grant_type: grant, client_id: client.id, device_code: codes.device_code }) }));
  assert.equal(result.status, 200);
  const token = await result.json() as { token_type: string; access_token: string; refresh_token: string };
  assert.equal(token.token_type, 'DPoP');
  assert.ok(token.refresh_token);

  const url = api + '/42';
  const request = new Request(url, { headers: {
    authorization: 'DPoP ' + token.access_token, DPoP: proof('GET', url, token.access_token),
  } });
  const auth = await oauth.authenticate(request, { publicOrigin: 'https://api.example', resource: api, scopes: ['read'] });
  assert.ok(!(auth instanceof Response));
  assert.equal(auth.subjectId, 'demo-user');
  console.log('Device approval and DPoP-protected API access passed.');
} finally { await core.close(); }
