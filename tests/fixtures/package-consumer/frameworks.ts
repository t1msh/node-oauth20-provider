import assert from 'node:assert/strict';
import Hapi from '@hapi/hapi';
import Fastify from 'fastify';
import type { AuthorizationServer } from 'oauth20-provider';
import { createHapiAdapter } from 'oauth20-provider/hapi';
import type { HapiOAuthAppState } from 'oauth20-provider/hapi';
import { createFastifyAdapter } from 'oauth20-provider/fastify';

const tokenHeaders = { 'content-type': 'application/x-www-form-urlencoded',
  authorization: 'Basic ' + Buffer.from('consumer:test').toString('base64') };
const tokenBody = 'grant_type=client_credentials&scope=read';

/** Exercise the installed declarations and real framework lifecycle, without source aliases. */
export async function verifyFrameworkAdapters(core: AuthorizationServer): Promise<void> {
  await verifyFastify(core);
  await verifyHapi(core);
}

async function verifyFastify(core: AuthorizationServer): Promise<void> {
  const app = Fastify();
  const oauth = createFastifyAdapter(core);
  try {
    await app.register(oauth.plugin);
    app.get('/resource', { preHandler: oauth.bearer({ scopes: ['read'] }) }, function resource(request) {
      return { clientId: request.oauth?.clientId };
    });
    const metadata = await app.inject({ url: '/.well-known/oauth-authorization-server' });
    assert.equal(metadata.json<{ issuer: string }>().issuer, core.issuer);
    const issued = await app.inject({ method: 'POST', url: '/token', headers: tokenHeaders, payload: tokenBody });
    assert.equal(issued.statusCode, 200);
    const { access_token } = issued.json<{ access_token: string }>();
    const resource = await app.inject({ url: '/resource', headers: { authorization: 'Bearer ' + access_token } });
    assert.equal(resource.statusCode, 200);
    assert.equal(resource.json<{ clientId: string }>().clientId, 'consumer');
    const payload = new URLSearchParams({ token: access_token }).toString();
    const request = { method: 'POST' as const, headers: tokenHeaders, payload };
    const active = await app.inject({ ...request, url: '/introspect' });
    assert.equal(active.json<{ active: boolean }>().active, true);
    assert.equal((await app.inject({ ...request, url: '/revoke' })).statusCode, 200);
    assert.deepEqual((await app.inject({ ...request, url: '/introspect' })).json(), { active: false });
    assert.equal((await app.inject({ url: '/resource' })).statusCode, 401);
    const duplicate = await app.inject({ method: 'POST', url: '/token', headers: tokenHeaders,
      payload: tokenBody + '&scope=read' });
    assert.equal(duplicate.statusCode, 400);
    assert.equal(duplicate.json<{ error: string }>().error, 'invalid_request');
  } finally { await app.close(); }
}

async function verifyHapi(core: AuthorizationServer): Promise<void> {
  const app = Hapi.server({ host: '127.0.0.1', port: 0 });
  const oauth = createHapiAdapter(core);
  app.route(oauth.token());
  app.route([oauth.metadata(), oauth.revoke(), oauth.introspect()]);
  app.route({ method: 'GET', path: '/resource', options: { pre: [oauth.bearer({ scopes: ['read'] })] },
    handler(request) { return { clientId: (request.app as HapiOAuthAppState).oauth?.clientId }; } });
  try {
    await app.start();
    const metadata = await fetch(app.info.uri + '/.well-known/oauth-authorization-server');
    assert.equal((await metadata.json() as { issuer: string }).issuer, core.issuer);
    const issued = await fetch(app.info.uri + '/token', { method: 'POST', headers: tokenHeaders, body: tokenBody });
    assert.equal(issued.status, 200);
    const { access_token } = await issued.json() as { access_token: string };
    const resource = await fetch(app.info.uri + '/resource', { headers: { authorization: 'Bearer ' + access_token } });
    assert.equal(resource.status, 200);
    assert.equal((await resource.json() as { clientId: string }).clientId, 'consumer');
    const request = { method: 'POST', headers: tokenHeaders, body: new URLSearchParams({ token: access_token }).toString() };
    const active = await fetch(app.info.uri + '/introspect', request);
    assert.equal((await active.json() as { active: boolean }).active, true);
    assert.equal((await fetch(app.info.uri + '/revoke', request)).status, 200);
    assert.deepEqual(await (await fetch(app.info.uri + '/introspect', request)).json(), { active: false });
    assert.equal((await fetch(app.info.uri + '/resource')).status, 401);
    const duplicate = await fetch(app.info.uri + '/token', { method: 'POST', headers: tokenHeaders,
      body: tokenBody + '&scope=read' });
    assert.equal(duplicate.status, 400);
    assert.equal((await duplicate.json() as { error: string }).error, 'invalid_request');
  } finally { await app.stop(); }
}
