import assert from 'node:assert/strict';
import { request as httpRequest } from 'node:http';
import type { Server } from 'node:http';
import { test } from 'node:test';
import express from 'express';
import { createAuthorizationServer } from '../../../src/index.ts';
import type { Client } from '../../../src/index.ts';
import { createExpressMiddleware } from './index.ts';
import { createMemoryStore } from '../../storage/memory/store.ts';

const secret = 'fixture-secret';
function basic(clientId = 'alpha'): string {
  return 'Basic ' + Buffer.from(`${clientId}:${secret}`).toString('base64');
}

async function fixture(preparse = false) {
  const clients: Client[] = ['alpha', 'beta'].map(id => ({
    id, type: 'confidential', grantTypes: ['client_credentials'],
    authenticationMethods: ['client_secret_basic'], scopes: ['read', 'write'], defaultScopes: ['read'],
  }));
  const authorizationServer = createAuthorizationServer({
    store: createMemoryStore(),
    clients: { async findClient(id) { return clients.find(client => client.id === id) ?? null; } },
    async authenticateClient(_client, candidate) { return candidate === secret; },
    resource: 'urn:test:api',
  });
  await authorizationServer.ready();
  const app = express();
  if (preparse) app.use(express.urlencoded({ extended: false }));
  const oauth = createExpressMiddleware(authorizationServer, {
    async getContext(request) { return { requestId: request.method }; },
  });
  app.all('/token', oauth.token);
  app.get('/resource', oauth.bearer({ scopes: ['read'] }), (_request, response) => {
    response.json(response.locals.oauth);
  });
  app.get('/write', oauth.bearer({ scopes: ['write'] }), (_request, response) => {
    response.json({ authorized: true });
  });
  const listener = await new Promise<Server>((resolve, reject) => {
    const candidate = app.listen(0, '127.0.0.1', error => error ? reject(error) : resolve(candidate));
    candidate.once('error', reject);
  });
  const address = listener.address();
  assert.ok(address !== null && typeof address !== 'string');
  const base = `http://127.0.0.1:${address.port}`;
  return {
    base,
    async issue(clientId = 'alpha') {
      return fetch(base + '/token', {
        method: 'POST',
        headers: { authorization: basic(clientId), 'content-type': 'application/x-www-form-urlencoded' },
        body: 'grant_type=client_credentials',
      });
    },
    async close() {
      await new Promise<void>((resolve, reject) => listener.close(error => error ? reject(error) : resolve()));
      await authorizationServer.close();
    },
  };
}

test('Express issues an opaque token and authenticates the resource request', async () => {
  const app = await fixture();
  try {
    const issued = await app.issue();
    assert.equal(issued.status, 200);
    assert.equal(issued.headers.get('cache-control'), 'no-store');
    assert.equal(issued.headers.get('pragma'), 'no-cache');
    const token = await issued.json() as { access_token: string; token_type: string; scope: string };
    assert.equal(token.token_type.toLowerCase(), 'bearer');
    assert.equal(token.scope, 'read');
    const response = await fetch(app.base + '/resource', { headers: { authorization: `Bearer ${token.access_token}` } });
    assert.equal(response.status, 200);
    const context = await response.json() as { clientId: string; scopes: string[]; access_token?: string };
    assert.equal(context.clientId, 'alpha');
    assert.deepEqual(context.scopes, ['read']);
    assert.equal(context.access_token, undefined);
  } finally { await app.close(); }
});

test('Express rejects malformed UTF-8 bytes before form parsing', async () => {
  const app = await fixture();
  try {
    const body = Buffer.concat([Buffer.from('grant_type=client_credentials&extra='), Buffer.from([0xff])]);
    const result = await fetch(app.base + '/token', {
      method: 'POST', headers: { authorization: basic(), 'content-type': 'application/x-www-form-urlencoded' }, body,
    });
    assert.equal(result.status, 400);
    assert.equal((await result.json() as { error: string }).error, 'invalid_request');
  } finally { await app.close(); }
});

test('Express returns Bearer challenges and enforces required scope', async () => {
  const app = await fixture();
  try {
    const absent = await fetch(app.base + '/resource');
    assert.equal(absent.status, 401);
    assert.match(absent.headers.get('www-authenticate') ?? '', /^Bearer/);
    assert.doesNotMatch(absent.headers.get('www-authenticate') ?? '', /invalid_token/);
    await absent.arrayBuffer();
    const invalid = await fetch(app.base + '/resource', { headers: { authorization: 'Bearer ' + 'A'.repeat(43) } });
    assert.equal(invalid.status, 401);
    assert.match(invalid.headers.get('www-authenticate') ?? '', /invalid_token/);
    await invalid.arrayBuffer();
    const issued = await app.issue();
    const token = await issued.json() as { access_token: string };
    const denied = await fetch(app.base + '/write', { headers: { authorization: `Bearer ${token.access_token}` } });
    assert.equal(denied.status, 403);
    assert.match(denied.headers.get('www-authenticate') ?? '', /insufficient_scope/);
    await denied.arrayBuffer();
  } finally { await app.close(); }
});

test('Express preserves duplicate form parameters for rejection by the core', async () => {
  const app = await fixture();
  try {
    const response = await fetch(app.base + '/token', {
      method: 'POST',
      headers: { authorization: basic(), 'content-type': 'application/x-www-form-urlencoded' },
      body: 'grant_type=client_credentials&grant_type=client_credentials',
    });
    assert.equal(response.status, 400);
    assert.equal((await response.json() as { error: string }).error, 'invalid_request');
  } finally { await app.close(); }
});

test('Express rejects oversized and pre-parsed bodies as JSON OAuth errors', async () => {
  for (const preparse of [false, true]) {
    const app = await fixture(preparse);
    try {
      const response = await fetch(app.base + '/token', {
        method: 'POST',
        headers: { authorization: basic(), 'content-type': 'application/x-www-form-urlencoded' },
        body: preparse ? 'grant_type=client_credentials' : 'padding=' + 'a'.repeat(17_000),
      });
      assert.equal(response.status, preparse ? 400 : 413);
      assert.match(response.headers.get('content-type') ?? '', /application\/json/);
      assert.equal(response.headers.get('cache-control'), 'no-store');
      assert.deepEqual(await response.json(), {
        error: 'invalid_request',
        error_description: preparse ? 'Invalid request body' : 'Request body is too large',
      });
    } finally { await app.close(); }
  }
});

test('Express rejects duplicate raw Authorization headers', async () => {
  const app = await fixture();
  try {
    const status = await new Promise<number>((resolve, reject) => {
      const request = httpRequest(app.base + '/resource', {
        headers: ['Authorization', 'Bearer first', 'Authorization', 'Bearer second'],
      }, response => {
        response.resume();
        response.on('end', () => resolve(response.statusCode ?? 0));
      });
      request.on('error', reject);
      request.end();
    });
    assert.equal(status, 400);
  } finally { await app.close(); }
});

test('Express keeps concurrent client authorization contexts separate', async () => {
  const app = await fixture();
  try {
    const clients = ['alpha', 'beta'];
    const tokens = await Promise.all(clients.map(async id => {
      const issued = await app.issue(id);
      assert.equal(issued.status, 200);
      return await issued.json() as { access_token: string };
    }));
    const contexts = await Promise.all(tokens.map(async token => {
      const response = await fetch(app.base + '/resource', { headers: { authorization: `Bearer ${token.access_token}` } });
      assert.equal(response.status, 200);
      return await response.json() as { clientId: string };
    }));
    assert.deepEqual(contexts.map(context => context.clientId), clients);
  } finally { await app.close(); }
});
