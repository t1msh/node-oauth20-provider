import assert from 'node:assert/strict';
import test from 'node:test';
import { createAuthorizationServer } from '../src/index.ts';
import type { RefreshTokenServerOptions } from '../src/index.ts';
import { createMemoryStore } from '../adapters/storage/memory/store.ts';
import { clients } from './fixtures/extensions.ts';
import { codeRequest, issuer, pair, post, resource, rotate } from './fixtures/management.ts';

class ServerOptions {
  readonly issuer = issuer;
  readonly resource = resource;
  readonly store = createMemoryStore();
  readonly clients = { async findClient(id: string) { return clients(id); } };
  readonly authorization = {};
  get refresh() { return {}; }
  #credential = 'demo-secret';
  async authenticateClient(_client: unknown, candidate: string) { return candidate === this.#credential; }
}

test('prototype options keep the advertised refresh flow and method receiver', async () => {
  const options: RefreshTokenServerOptions = new ServerOptions();
  const server = createAuthorizationServer(options);
  try {
    assert.ok((server.metadata().body.grant_types_supported as string[]).includes('refresh_token'));
    const unknown = await server.token(rotate('unknown'));
    assert.equal(unknown.body.error, 'invalid_grant');
    assert.equal(unknown.body.access_token, undefined);
    const original = pair(await server.token(await codeRequest(server)));
    const next = pair(await server.token(rotate(original.refresh)));
    assert.notEqual(original.refresh, next.refresh);
    const service = await server.token(post({ grant_type: 'client_credentials' }, 'owner'));
    assert.equal(service.status, 200);
  } finally { await server.close(); }
});

for (const flow of ['authorization', 'refresh'] as const) {
  test('removing ' + flow + ' from host options cannot redirect a public grant to client credentials', async () => {
    let serviceCalls = 0;
    const options = {
      issuer, resource, store: createMemoryStore(), authorization: {}, refresh: {},
      clients: { async findClient(id: string) { return clients(id); } },
      async authenticateClient() { return false; },
      policy: { async authorizeClientCredentials() { serviceCalls++; return {}; } },
    };
    const server = createAuthorizationServer(options);
    try {
      const code = await codeRequest(server);
      const original = pair(await server.token(code));
      const firstRotation = rotate(original.refresh);
      const next = pair(await server.token(firstRotation));
      Reflect.deleteProperty(options, flow);
      const replay = await server.token(flow === 'authorization' ? code : firstRotation);
      assert.equal(replay.body.error, 'invalid_grant');
      assert.equal(replay.body.access_token, undefined);
      assert.equal(serviceCalls, 0);
      await assert.rejects(server.authenticate({ headers: { authorization: 'Bearer ' + next.access } }));
    } finally { await server.close(); }
  });
}
