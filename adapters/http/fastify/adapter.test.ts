import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { connect } from 'node:net';
import test from 'node:test';
import Fastify from 'fastify';
import type { FastifyInstance } from 'fastify';
import { createAuthorizationServer } from '../../../src/index.ts';
import type { Client, ConsentChallenge, RequestContext } from '../../../src/index.ts';
import { createMemoryStore } from '../../storage/memory/store.ts';
import { createFastifyAdapter } from './index.ts';
import type { FastifyAdapterOptions } from './index.ts';

const FORM = 'application/x-www-form-urlencoded';
const resource = 'urn:fastify:api';
const secret = 'fastify-fixture-secret';
const redirectUri = 'https://client.example/callback';
const verifier = 'v'.repeat(43);
const browserClient: Client = { id: 'browser', type: 'public', scopes: ['read', 'write'], defaultScopes: ['read'],
  grantTypes: ['authorization_code', 'refresh_token'], authenticationMethods: ['none'], redirectUris: [redirectUri] };
const client: Client = { id: 'client', type: 'confidential', scopes: ['read', 'write'], defaultScopes: ['read'],
  grantTypes: ['client_credentials'], authenticationMethods: ['client_secret_basic'] };

function basic(candidate = secret): string { return 'Basic ' + Buffer.from('client:' + candidate).toString('base64'); }
function authorizationQuery(): string {
  return new URLSearchParams({ client_id: browserClient.id, response_type: 'code', redirect_uri: redirectUri,
    scope: 'read write', state: 'application-state', code_challenge_method: 'S256',
    code_challenge: createHash('sha256').update(verifier).digest('base64url') }).toString();
}

async function fixture(options: FastifyAdapterOptions = {}, tenantId?: string, policy?: string) {
  const contexts: RequestContext[] = [];
  const authorizationServer = createAuthorizationServer({ store: createMemoryStore(), resource,
    authorization: {}, refresh: {},
    clients: { async findClient(id, context) {
      contexts.push(context);
      const found = [client, browserClient].find(candidate => candidate.id === id);
      return found === undefined ? null : { ...found, ...(tenantId === undefined ? {} : { tenantId }) };
    } },
    async authenticateClient(_client, candidate) { return candidate === secret; },
  });
  const app = Fastify();
  if (policy) app.addHook('onRequest', async function hostPolicy(_request, reply) {
    reply.header('Content-Security-Policy', policy);
  });
  // A host parser must survive OAuth's scoped raw parser registration.
  app.addContentTypeParser(FORM, { parseAs: 'string' }, function hostParser(_request, body, done) {
    done(null, { hostParsed: true, body });
  });
  app.post('/host', async function host(request) { return request.body; });
  const oauth = createFastifyAdapter(authorizationServer, {
    authorization: {
      getIdentity() { return { subjectId: 'alice', sessionId: 'trusted-browser-session' }; },
      renderConsent(challenge, _request, reply) { reply.send(challenge); },
    }, ...options,
  });
  await app.register(oauth.plugin, { prefix: '/oauth' });
  app.get('/resource', { preHandler: oauth.bearer({ scopes: ['read'], resource }) }, async function protectedResource(request) {
    assert.ok(request.oauth);
    assert.equal(Object.isFrozen(request.oauth), true);
    assert.equal(Object.isFrozen(request.oauth.scopes), true);
    assert.equal(Object.getOwnPropertyDescriptor(request, 'oauth')?.writable, false);
    return request.oauth;
  });
  app.get('/write', { preHandler: oauth.bearer({ scopes: ['write'] }) }, async function writableResource() { return { allowed: true }; });
  app.get('/other-resource', { preHandler: oauth.bearer({ resource: 'urn:other' }) }, async function otherResource() { return {}; });
  app.get('/stacked', { preHandler: [oauth.bearer({ scopes: ['read'] }), oauth.bearer({ resource })] },
    async function stackedResource(request) { return request.oauth; });
  app.get('/stacked-denied', { preHandler: [oauth.bearer({ scopes: ['read'] }), oauth.bearer({ scopes: ['write'] })] },
    async function deniedStack() { assert.fail('A failed Bearer hook must stop the host handler'); });
  await app.ready();
  return { app, contexts, authorizationServer,
    issue(payload = 'grant_type=client_credentials', headers: Record<string, string | string[]> = {}) {
      return app.inject({ method: 'POST', url: '/oauth/token', payload, headers: { 'content-type': FORM, authorization: basic(), ...headers } });
    },
    async close() { await app.close(); await authorizationServer.close(); },
  };
}

test('Fastify HEAD /authorize cannot start a browser transaction', async () => {
  const f = await fixture();
  try {
    const result = await f.app.inject({ method: 'HEAD', url: '/oauth/authorize?' + authorizationQuery() });
    assert.ok(result.statusCode >= 400 && result.statusCode < 500);
    assert.equal(f.contexts.length, 0);
    assert.equal(result.headers.location, undefined);
  } finally { await f.close(); }
});

test('Fastify inject issues Client Credentials and attaches immutable Bearer authority to one request', async () => {
  const f = await fixture();
  try {
    const issued = await f.issue();
    assert.equal(issued.statusCode, 200, issued.body);
    assert.equal(issued.headers['cache-control'], 'no-store');
    assert.equal(issued.headers.pragma, 'no-cache');
    const token = issued.json<{ access_token: string; token_type: string; scope: string }>();
    assert.equal(token.scope, 'read');
    const valid = await f.app.inject({ url: '/resource', headers: { authorization: 'Bearer ' + token.access_token } });
    assert.equal(valid.statusCode, 200, valid.body);
    assert.equal(valid.json().clientId, client.id);
    assert.equal(valid.json().resource, resource);
    assert.equal(valid.json().tokenHash, undefined);
    assert.equal(valid.json().issuedAt, undefined);
    assert.equal((await f.app.inject('/resource')).statusCode, 401);
    const denied = await f.app.inject({ url: '/write', headers: { authorization: 'Bearer ' + token.access_token } });
    assert.equal(denied.statusCode, 403);
    assert.match(String(denied.headers['www-authenticate']), /insufficient_scope/);
    assert.equal((await f.app.inject({ url: '/other-resource', headers: { authorization: 'Bearer ' + token.access_token } })).statusCode, 401);
    const stacked = await f.app.inject({ url: '/stacked', headers: { authorization: 'Bearer ' + token.access_token } });
    assert.equal(stacked.statusCode, 200, stacked.body);
    assert.equal(stacked.json().clientId, client.id);
    const stackedDenied = await f.app.inject({ url: '/stacked-denied', headers: { authorization: 'Bearer ' + token.access_token } });
    assert.equal(stackedDenied.statusCode, 403, stackedDenied.body);
  } finally { await f.close(); }
});

test('Fastify OAuth parser is scoped and rejects duplicate forms, malformed encoding, wrong media type and oversized payloads', async () => {
  const f = await fixture();
  try {
    const host = await f.app.inject({ method: 'POST', url: '/host', headers: { 'content-type': FORM }, payload: 'a=1&a=2' });
    assert.deepEqual(host.json(), { hostParsed: true, body: 'a=1&a=2' });
    for (const [body, contentType] of [
      ['grant_type=client_credentials&grant_type=client_credentials', FORM],
      ['grant_type=client_credentials&scope=%FF', FORM],
      ['{"grant_type":"client_credentials"}', 'application/json'],
      ['grant_type=client_credentials', FORM + '; charset=iso-8859-1'],
      ['grant_type=client_credentials', FORM + '; charset=utf-8; charset=utf-8'],
    ]) {
      const response = await f.issue(body, { 'content-type': contentType! });
      assert.equal(response.statusCode, 400, response.body);
      assert.equal(response.json().error, 'invalid_request');
      assert.equal(response.headers['cache-control'], 'no-store');
    }
    const oversized = await f.issue('grant_type=client_credentials&padding=' + 'x'.repeat(16 * 1024));
    assert.equal(oversized.statusCode, 413);
    assert.equal(oversized.json().error, 'invalid_request');
    const badBytes = await f.app.inject({ method: 'POST', url: '/oauth/token', headers: { 'content-type': FORM, authorization: basic() },
      payload: Buffer.from([0xc3, 0x28]) });
    assert.equal(badBytes.statusCode, 400);
    assert.equal(badBytes.json().error, 'invalid_request');
    const valid = await f.issue('grant_type=client_credentials', { 'content-type': FORM + '; charset="UTF-8"' });
    assert.equal(valid.statusCode, 200, valid.body);
  } finally { await f.close(); }
});

test('Fastify returns fixed OAuth errors, Basic/Bearer challenges and preserves duplicate query credentials', async () => {
  const f = await fixture();
  try {
    const invalid = await f.issue('grant_type=client_credentials', { authorization: basic('wrong-secret-never-echo') });
    assert.equal(invalid.statusCode, 401);
    assert.match(String(invalid.headers['www-authenticate']), /^Basic/);
    assert.equal(invalid.body.includes('wrong-secret-never-echo'), false);
    const missing = await f.app.inject('/resource');
    assert.equal(missing.statusCode, 401);
    assert.equal(missing.headers['www-authenticate'], 'Bearer');
    const duplicate = await f.app.inject('/resource?access_token=one&access_token=two');
    assert.equal(duplicate.statusCode, 400);
    const unknown = await f.issue('grant_type=password');
    assert.equal(unknown.statusCode, 400);
    assert.equal(unknown.json().error, 'unsupported_grant_type');
  } finally { await f.close(); }
});

test('Fastify preserves the consent CSP set by a host hook', async () => {
  const policy = "form-action 'self'; frame-ancestors 'none'";
  const f = await fixture({}, undefined, policy);
  try {
    const consent = await f.app.inject('/oauth/authorize?' + authorizationQuery());
    assert.equal(consent.statusCode, 200);
    assert.equal(consent.headers['content-security-policy'], policy);
    assert.equal(consent.headers['cache-control'], 'no-store');
    assert.equal(consent.headers['referrer-policy'], 'no-referrer');
  } finally { await f.close(); }
});

test('Fastify authorization, consent decision, PKCE exchange and refresh rotation share the native token route', async () => {
  const f = await fixture();
  try {
    const start = await f.app.inject('/oauth/authorize?' + authorizationQuery());
    assert.equal(start.statusCode, 200, start.body);
    assert.equal(start.headers['referrer-policy'], 'no-referrer');
    assert.match(String(start.headers['content-security-policy']), /frame-ancestors 'none'/);
    const consent = start.json<ConsentChallenge>();
    assert.equal(consent.kind, 'consent');
    const decision = new URLSearchParams({ transaction_id: consent.transactionId, csrf_token: consent.csrfToken, decision: 'approve' }).toString();
    const duplicate = await f.app.inject({ method: 'POST', url: '/oauth/decision', headers: { 'content-type': FORM }, payload: decision + '&decision=deny' });
    assert.equal(duplicate.statusCode, 400);
    const wrongType = await f.app.inject({ method: 'POST', url: '/oauth/decision', headers: { 'content-type': FORM + '; charset=latin1' }, payload: decision });
    assert.equal(wrongType.statusCode, 400);
    const approved = await f.app.inject({ method: 'POST', url: '/oauth/decision', headers: { 'content-type': FORM }, payload: decision });
    assert.equal(approved.statusCode, 302, approved.body);
    const target = new URL(String(approved.headers.location));
    assert.equal(target.searchParams.get('state'), 'application-state');
    const exchanged = await f.app.inject({ method: 'POST', url: '/oauth/token', headers: { 'content-type': FORM }, payload:
      new URLSearchParams({ grant_type: 'authorization_code', client_id: browserClient.id, code: target.searchParams.get('code')!,
        redirect_uri: redirectUri, code_verifier: verifier }).toString() });
    assert.equal(exchanged.statusCode, 200, exchanged.body);
    const pair = exchanged.json<{ access_token: string; refresh_token: string }>();
    const refresh = new URLSearchParams({ grant_type: 'refresh_token', client_id: browserClient.id, refresh_token: pair.refresh_token, scope: 'read' }).toString();
    const rotated = await f.app.inject({ method: 'POST', url: '/oauth/token', headers: { 'content-type': FORM }, payload: refresh });
    assert.equal(rotated.statusCode, 200, rotated.body);
    assert.notEqual(rotated.json().refresh_token, pair.refresh_token);
    const valid = await f.app.inject({ url: '/resource', headers: { authorization: 'Bearer ' + rotated.json().access_token } });
    assert.equal(valid.statusCode, 200);
    assert.equal(valid.json().subjectId, 'alice');
    assert.equal((await f.app.inject({ method: 'POST', url: '/oauth/token', headers: { 'content-type': FORM }, payload: refresh })).statusCode, 400);
    assert.equal((await f.app.inject({ url: '/resource', headers: { authorization: 'Bearer ' + rotated.json().access_token } })).statusCode, 401);
  } finally { await f.close(); }
});

test('Fastify uses trusted context and host identity without inferring either from OAuth parameters', async () => {
  const f = await fixture({ getContext() { return { tenantId: 'trusted-tenant', requestId: 'trusted-request' }; } }, 'trusted-tenant');
  try {
    const issued = await f.issue('grant_type=client_credentials&tenantId=attacker');
    assert.equal(issued.statusCode, 200, issued.body);
    const response = await f.app.inject({ url: '/resource', headers: { authorization: 'Bearer ' + issued.json().access_token, 'x-tenant-id': 'attacker' } });
    assert.equal(response.statusCode, 200);
    assert.equal(response.json().tenantId, 'trusted-tenant');
    assert.ok(f.contexts.length > 0);
    assert.ok(f.contexts.every(context => context.tenantId === 'trusted-tenant' && context.requestId === 'trusted-request'));
  } finally { await f.close(); }
  const anonymous = await fixture({ authorization: { getIdentity() { return null; }, renderConsent() { assert.fail('No consent for anonymous browsers'); } } });
  try { assert.equal((await anonymous.app.inject('/oauth/authorize?' + authorizationQuery())).statusCode, 401); }
  finally { await anonymous.close(); }
});

async function listen(app: FastifyInstance): Promise<string> { return app.listen({ host: '127.0.0.1', port: 0 }); }
async function rawRequest(base: string, headers: readonly string[], body: string): Promise<{ status: number; body: string }> {
  return new Promise((resolve, reject) => {
    const url = new URL(base);
    const socket = connect({ host: url.hostname, port: Number(url.port) });
    let response = '';
    socket.setEncoding('utf8');
    socket.setTimeout(2000, () => { socket.destroy(new Error('Raw HTTP test timed out')); });
    socket.once('connect', () => {
      const fields: string[] = [];
      for (let index = 0; index < headers.length; index += 2) fields.push(headers[index] + ': ' + headers[index + 1]);
      socket.write('POST /oauth/token HTTP/1.1\r\n' + fields.join('\r\n') + '\r\nConnection: close\r\n\r\n' + body);
    });
    socket.on('data', chunk => { response += String(chunk); });
    socket.once('error', reject);
    socket.once('end', () => {
      const boundary = response.indexOf('\r\n\r\n');
      const status = Number(/^HTTP\/1\.1 (\d+)/.exec(response)?.[1]);
      resolve({ status, body: response.slice(boundary + 4) });
    });
  });
}

test('Fastify real HTTP preserves repeated Authorization and Content-Type headers', async () => {
  const f = await fixture();
  try {
    const base = await listen(f.app);
    const body = 'grant_type=client_credentials';
    const common = ['Host', new URL(base).host, 'Content-Length', String(Buffer.byteLength(body))];
    const auth = await rawRequest(base, [...common, 'Content-Type', FORM, 'Authorization', basic(), 'Authorization', basic()], body);
    assert.equal(auth.status, 400, auth.body);
    assert.equal(JSON.parse(auth.body).error, 'invalid_request');
    const contentType = await rawRequest(base, [...common, 'Content-Type', FORM, 'Content-Type', FORM, 'Authorization', basic()], body);
    assert.equal(contentType.status, 400, contentType.body);
    assert.equal(JSON.parse(contentType.body).error, 'invalid_request');
    const issued = await fetch(base + '/oauth/token', { method: 'POST', headers: { 'content-type': FORM, authorization: basic() }, body });
    assert.equal(issued.status, 200);
    const pair = await issued.json() as { access_token: string };
    const resourceResponse = await fetch(base + '/resource', { headers: { authorization: 'Bearer ' + pair.access_token } });
    assert.equal(resourceResponse.status, 200);
    await resourceResponse.arrayBuffer();
  } finally { await f.close(); }
});
