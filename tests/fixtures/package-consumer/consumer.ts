import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { createAuthorizationServer, OperationCancelledError } from 'oauth20-provider';
import type { AuditEvent, Client, HttpResponse, RequestContext } from 'oauth20-provider';
import { createExpressMiddleware } from 'oauth20-provider/express';
import { createSqliteStore } from 'oauth20-provider/sqlite';
import type { SqliteStore, SqliteStoreOptions } from 'oauth20-provider/sqlite';
import { createMemoryStore } from 'oauth20-provider/memory';
import type { RefreshTokenStore, OperationContext, RotateRefreshTokenInput } from 'oauth20-provider/storage';
import { verifyFrameworkAdapters } from './frameworks.ts';

// This file is copied into an isolated installed-package consumer. Its own
// tsconfig has no repository path aliases, so imports check the published types.
const client: Client = {
  id: 'consumer', type: 'confidential', grantTypes: ['client_credentials'],
  scopes: ['read'], authenticationMethods: ['client_secret_basic'],
};
const publicClient: Client = {
  ...client, id: 'public', type: 'public',
  grantTypes: ['authorization_code', 'refresh_token'], authenticationMethods: ['none'],
  redirectUris: ['https://client.example/cb'],
};
assert.equal(typeof createMemoryStore, 'function');
// Installed consumers can implement the storage contract without source aliases.
const memory: RefreshTokenStore = createMemoryStore();
function rotateStored(input: RotateRefreshTokenInput, operation?: OperationContext) {
  return memory.rotateRefreshToken(input, operation);
}
assert.equal(typeof rotateStored, 'function');
const contexts: RequestContext[] = [];
const events: AuditEvent[] = [];
const sqliteOptions: SqliteStoreOptions = { filename: 'consumer.sqlite' };
const store: SqliteStore = createSqliteStore(sqliteOptions);
const server = createAuthorizationServer({
  issuer: 'https://auth.example', revocation: true, introspection: { clientIds: [client.id] },
  resource: 'urn:consumer', authorization: {}, refresh: {},
  store,
  clients: { async findClient(id, context, operation) {
    assert.ok(operation && operation.signal instanceof AbortSignal);
    operation.throwIfAborted();
    contexts.push(context);
    return id === client.id ? client : id === publicClient.id ? publicClient : null;
  } },
  async authenticateClient(_client, secret) { return secret === 'test'; },
  logger: { event(event) { events.push(event); } },
});
const headers = { 'content-type': 'application/x-www-form-urlencoded' };
const bearer = (token: string) => ({ headers: { authorization: 'Bearer ' + token } });

function credential(response: HttpResponse, name: 'access_token' | 'refresh_token'): string {
  assert.equal(response.status, 200);
  const value = response.body[name];
  assert.equal(typeof value, 'string');
  assert.ok(typeof value === 'string' && value.length > 0);
  return value;
}
async function rotate(token: string) {
  return server.token({ method: 'POST', headers, body: new URLSearchParams({
    grant_type: 'refresh_token', client_id: 'public', refresh_token: token,
  }).toString() });
}

try {
  // The second runtime opens the first runtime's database and client state.
  if (existsSync('client-state.json')) {
    const previous: unknown = JSON.parse(readFileSync('client-state.json', 'utf8'));
    assert.ok(typeof previous === 'object' && previous !== null
      && 'access_token' in previous && typeof previous.access_token === 'string'
      && 'refresh_token' in previous && typeof previous.refresh_token === 'string');
    assert.equal((await server.authenticate(bearer(previous.access_token))).subjectId, 'consumer-user');
    assert.equal((await rotate(previous.refresh_token)).status, 200);
  }

  const issued = await server.token({ method: 'POST', headers: {
    ...headers, authorization: 'Basic ' + Buffer.from('consumer:test').toString('base64'),
  }, body: 'grant_type=client_credentials&scope=read', timeoutMs: 5000,
    context: { attributes: { deviceId: 'consumer-device' } } });
  assert.equal(contexts.at(-1)?.attributes?.deviceId, 'consumer-device');
  assert.ok(events.some(event => event.name === 'token_issued'));
  assert.equal(JSON.stringify(events).includes('consumer-device'), false);
  const cancellation = new AbortController();
  cancellation.abort('private-abort-reason');
  await assert.rejects(server.authenticate({ headers: {}, signal: cancellation.signal }), OperationCancelledError);
  assert.equal(JSON.stringify(events).includes('private-abort-reason'), false);
  assert.equal((await server.authenticate({ ...bearer(credential(issued, 'access_token')), requiredScopes: ['read'] })).clientId, client.id);
  assert.equal(typeof createExpressMiddleware(server).token, 'function');

  const identity = { subjectId: 'consumer-user', sessionId: 'consumer-session' };
  const verifier = 'v'.repeat(43);
  const challenge = await server.authorize({ identity, query: new URLSearchParams({
    response_type: 'code', client_id: publicClient.id, redirect_uri: 'https://client.example/cb',
    code_challenge_method: 'S256', code_challenge: createHash('sha256').update(verifier).digest('base64url'),
    state: 'consumer-state', scope: 'read',
  }).toString() });
  assert.ok('kind' in challenge && challenge.kind === 'consent');
  const decision = await server.decide({ identity, body: new URLSearchParams({
    transaction_id: challenge.transactionId, csrf_token: challenge.csrfToken, decision: 'approve',
  }).toString() });
  assert.equal(decision.status, 302);
  const location = decision.headers.Location;
  assert.ok(location);
  const callback = new URL(location);
  assert.equal(callback.searchParams.get('iss'), server.issuer);
  assert.equal(callback.searchParams.get('state'), 'consumer-state');
  const code = callback.searchParams.get('code');
  assert.ok(code);
  const codeToken = await server.token({ method: 'POST', headers, body: new URLSearchParams({
    grant_type: 'authorization_code', client_id: publicClient.id, code,
    redirect_uri: 'https://client.example/cb', code_verifier: verifier,
  }).toString() });
  assert.equal((await server.authenticate(bearer(credential(codeToken, 'access_token')))).subjectId, identity.subjectId);
  const initialRefresh = credential(codeToken, 'refresh_token');
  const refreshed = await rotate(initialRefresh);
  const access = credential(refreshed, 'access_token');
  const refresh = credential(refreshed, 'refresh_token');
  assert.equal(server.metadata().body.issuer, 'https://auth.example');
  const inspect = { method: 'POST', headers: {
    ...headers, authorization: 'Basic ' + Buffer.from('consumer:test').toString('base64'),
  }, body: new URLSearchParams({ token: refresh }).toString() };
  assert.equal((await server.introspect(inspect)).body.active, true);
  const revoke = { ...inspect, body: new URLSearchParams({ token: credential(issued, 'access_token') }).toString() };
  assert.equal((await server.revoke(revoke)).status, 200);
  assert.deepEqual((await server.introspect(revoke)).body, { active: false });
  assert.notEqual(refresh, initialRefresh);
  writeFileSync('client-state.json', JSON.stringify({ access_token: access, refresh_token: refresh }), { mode: 0o600 });
  await verifyFrameworkAdapters(server);
} finally {
  await server.close();
}

console.log(JSON.stringify({ bun: Boolean(process.versions.bun), version: process.versions.bun ?? process.versions.node }));
