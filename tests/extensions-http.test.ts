import assert from 'node:assert/strict';
import test from 'node:test';
import { once } from 'node:events';
import express from 'express';
import Hapi from '@hapi/hapi';
import Fastify from 'fastify';
import { createExpressMiddleware } from '../adapters/http/express/index.ts';
import { createHapiAdapter } from '../adapters/http/hapi/index.ts';
import { createFastifyAdapter } from '../adapters/http/fastify/index.ts';
import { createMemoryStore } from '../adapters/storage/memory/store.ts';
import type { AuthorizationServer } from '../src/index.ts';
import { basic } from './fixtures/management.ts';
import { apiUrl, extended, sha, signer } from './fixtures/extensions.ts';

const auth = { publicOrigin: 'https://api.example', scopes: ['read'] };
const path = '/orders/42';

async function expressHost(core: AuthorizationServer) {
  const app = express();
  const oauth = createExpressMiddleware(core);
  app.post(core.endpoints.deviceAuthorization!, oauth.deviceAuthorization);
  app.post(core.endpoints.token, oauth.token);
  app.get(path, oauth.bearer(auth), function resource(_req, res) { res.json({ ok: !!res.locals.oauth }); });
  const server = app.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const address = server.address();
  assert.ok(address && typeof address !== 'string');
  return { origin: 'http://127.0.0.1:' + address.port,
    async close() { server.close(); server.closeAllConnections(); await once(server, 'close'); } };
}

async function fastifyHost(core: AuthorizationServer) {
  const app = Fastify();
  const oauth = createFastifyAdapter(core);
  await app.register(oauth.plugin);
  app.get(path, { preHandler: oauth.bearer(auth) }, async function resource(req) { return { ok: !!req.oauth }; });
  const origin = await app.listen({ port: 0, host: '127.0.0.1' });
  return { origin, async close() { await app.close(); } };
}

async function hapiHost(core: AuthorizationServer) {
  const app = Hapi.server({ port: 0, host: '127.0.0.1' });
  const oauth = createHapiAdapter(core);
  app.route([oauth.deviceAuthorization(), oauth.token()]);
  app.route({ method: 'GET', path, options: { pre: [oauth.bearer(auth)] }, handler() { return { ok: true }; } });
  await app.start();
  return { origin: app.info.uri, async close() { await app.stop({ timeout: 0 }); } };
}

for (const host of [expressHost, fastifyHost, hapiHost]) {
  test(host.name + ' handles device forms and DPoP with a trusted external origin', async () => {
    const core = extended(createMemoryStore());
    const app = await host(core);
    try {
      const start = await fetch(app.origin + core.endpoints.deviceAuthorization, { method: 'POST',
        body: new URLSearchParams({ client_id: 'browser' }) });
      assert.equal(start.status, 200);
      assert.ok((await start.json() as { user_code: string }).user_code);
      const key = signer();
      const issued = await fetch(app.origin + core.endpoints.token, { method: 'POST',
        body: new URLSearchParams({ grant_type: 'client_credentials' }),
        headers: { authorization: basic('owner'), DPoP: key.proof() } });
      assert.equal(issued.status, 200);
      const { access_token, token_type } = await issued.json() as { access_token: string; token_type: string };
      assert.equal(token_type, 'DPoP');
      const headers = { authorization: 'DPoP ' + access_token, 'x-forwarded-host': 'ignored.example',
        dpop: key.proof({ htm: 'GET', htu: apiUrl, ath: sha(access_token) }) };
      const target = app.origin + path + '?page=1';
      const valid = await fetch(target, { headers });
      assert.equal(valid.status, 200);
      assert.deepEqual(await valid.json(), { ok: true });
      const replay = await fetch(target, { headers });
      assert.equal(replay.status, 401);
      assert.match(replay.headers.get('www-authenticate')!, /^DPoP/);
      await replay.text();
    } finally { await app.close(); await core.close(); }
  });
}
