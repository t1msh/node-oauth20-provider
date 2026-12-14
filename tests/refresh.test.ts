import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { createAuthorizationServer, OAuthError } from '../src/index.ts';
import type {
  AuthorizationIdentity, AuthorizationServer, RefreshTokenServerOptions,
  Client, ConsentChallenge, HttpResponse, RefreshTokenStore, RequestContext, TokenRequest,
} from '../src/index.ts';
import { createMemoryStore } from '../adapters/storage/memory/store.ts';

const initialTime = 1_700_000_000_000;
const day = 86_400;
const redirectUri = 'https://client.example/callback';
const verifier = 'refresh-client-verifier-'.repeat(3);
const challenge = createHash('sha256').update(verifier).digest('base64url');
const identity: AuthorizationIdentity = { subjectId: 'alice', sessionId: 'trusted-alice-session' };
const publicClient: Client = {
  id: 'public', type: 'public', grantTypes: ['authorization_code', 'refresh_token'],
  authenticationMethods: ['none'], scopes: ['read', 'write'], defaultScopes: ['read'],
  redirectUris: [redirectUri],
};
const confidentialClient: Client = {
  ...publicClient, id: 'confidential', type: 'confidential',
  grantTypes: ['authorization_code', 'refresh_token', 'client_credentials'],
  authenticationMethods: ['client_secret_basic', 'client_secret_post'],
};
const otherClient: Client = { ...publicClient, id: 'other-public' };
function hash(value: string): string { return createHash('sha256').update(value).digest('hex'); }
function basic(id = confidentialClient.id, secret = 'client-secret'): string {
  return 'Basic ' + Buffer.from(encodeURIComponent(id) + ':' + encodeURIComponent(secret)).toString('base64');
}
function fixture(
  overrides: Partial<Omit<RefreshTokenServerOptions, 'revocation' | 'introspection'>> = {},
  settings: { disableRefresh?: boolean; store?: RefreshTokenStore } = {},
) {
  let currentTime = initialTime;
  const store = settings.store ?? createMemoryStore() as RefreshTokenStore;
  const registered = new Map([publicClient, confidentialClient, otherClient].map(client => [client.id, client]));
  const { refresh = {}, ...settingsOverride } = overrides;
  const common = {
    store, authorization: {},
    resource: 'urn:example:api', clock: () => currentTime,
    clients: { async findClient(id: string) { return registered.get(id) ?? null; } },
    async authenticateClient(_client: Client, secret: string) { return secret === 'client-secret'; },
    ...settingsOverride,
  };
  const server = createAuthorizationServer(settings.disableRefresh ? common : { ...common, refresh });
  return { server, store, registered, setTime(time: number) { currentTime = time; } };
}
function request(fields: Record<string, string | undefined>, authorization?: string, ctx?: RequestContext): TokenRequest {
  const body = new URLSearchParams();
  for (const [key, value] of Object.entries(fields)) if (value !== undefined) body.set(key, value);
  return { method: 'POST', body: body.toString(), headers: {
    'content-type': 'application/x-www-form-urlencoded', ...(authorization === undefined ? {} : { authorization }),
  }, ...(ctx === undefined ? {} : { context: ctx }) };
}
function refreshRequest(token: string, fields: Record<string, string | undefined> = {}, authorization?: string, ctx?: RequestContext) {
  return request({ grant_type: 'refresh_token', client_id: authorization ? undefined : publicClient.id,
    refresh_token: token, ...fields }, authorization, ctx);
}
function error(response: HttpResponse, code: string, status = 400): void {
  assert.equal(response.status, status, JSON.stringify(response));
  assert.equal(response.body.error, code);
  assert.equal(response.headers['Cache-Control'], 'no-store');
}
function pair(response: HttpResponse) {
  assert.equal(response.status, 200, JSON.stringify(response));
  assert.equal(typeof response.body.access_token, 'string');
  assert.equal(typeof response.body.refresh_token, 'string');
  return { access: response.body.access_token as string, refresh: response.body.refresh_token as string, response };
}
async function issued(server: AuthorizationServer, client = publicClient.id, ctx?: RequestContext) {
  const authorization = await server.authorize({ identity,
    query: new URLSearchParams({ client_id: client, response_type: 'code', redirect_uri: redirectUri,
      scope: 'read write', code_challenge_method: 'S256', code_challenge: challenge }).toString(),
    ...(ctx === undefined ? {} : { context: ctx }),
  });
  assert.equal('kind' in authorization ? authorization.kind : authorization.body.error, 'consent');
  const consent = authorization as ConsentChallenge;
  const decision = await server.decide({ identity,
    body: new URLSearchParams({ transaction_id: consent.transactionId, csrf_token: consent.csrfToken, decision: 'approve' }).toString(),
    ...(ctx === undefined ? {} : { context: ctx }),
  });
  assert.equal(decision.status, 302);
  const code = new URL(decision.headers.Location!).searchParams.get('code');
  assert.ok(code);
  const authorizationHeader = client === confidentialClient.id ? basic() : undefined;
  const codeRequest = request({ grant_type: 'authorization_code', client_id: authorizationHeader ? undefined : client,
    code, redirect_uri: redirectUri, code_verifier: verifier }, authorizationHeader, ctx);
  return { response: await server.token(codeRequest), codeRequest };
}
async function valid(server: AuthorizationServer, token: string, ctx?: RequestContext) {
  return server.authenticate({ headers: { authorization: 'Bearer ' + token }, ...(ctx === undefined ? {} : { context: ctx }) });
}
async function revoked(server: AuthorizationServer, token: string, ctx?: RequestContext) {
  await assert.rejects(valid(server, token, ctx), (failure: unknown) => failure instanceof OAuthError && failure.code === 'invalid_token');
}

test('authorization-code issuance atomically creates hashed access and refresh records in one user grant', async () => {
  const f = fixture();
  const first = pair((await issued(f.server)).response);
  const record = await f.store.findRefreshToken(hash(first.refresh));
  assert.ok(record);
  assert.equal(record.tokenHash, hash(first.refresh));
  assert.notEqual(record.tokenHash, first.refresh);
  assert.equal(JSON.stringify(record).includes(first.refresh), false);
  assert.equal(record.subjectId, identity.subjectId);
  assert.equal(record.clientId, publicClient.id);
  assert.equal(record.resource, 'urn:example:api');
  assert.deepEqual(record.scopes, ['read', 'write']);
  assert.equal(record.issuedAt, initialTime);
  assert.equal(record.expiresAt, initialTime + 7 * day * 1000);
  assert.equal(record.familyExpiresAt, initialTime + 30 * day * 1000);
  assert.ok(record.version);
  assert.equal((await valid(f.server, first.access)).grantId, record.grantId);
});

test('refresh is opt-in and requires an authorization-code client permission; Client Credentials never returns refresh', async () => {
  const disabled = fixture({}, { disableRefresh: true });
  const withoutRefresh = (await issued(disabled.server)).response;
  assert.equal(withoutRefresh.status, 200);
  assert.equal(withoutRefresh.body.refresh_token, undefined);
  error(await disabled.server.token(refreshRequest('unknown')), 'unsupported_grant_type');
  const denied = fixture();
  denied.registered.set(publicClient.id, { ...publicClient, grantTypes: ['authorization_code'] });
  assert.equal((await issued(denied.server)).response.body.refresh_token, undefined);
  const cc = await denied.server.token(request({ grant_type: 'client_credentials', scope: 'read' }, basic()));
  assert.equal(cc.status, 200);
  assert.equal(cc.body.refresh_token, undefined);
});

test('refresh configuration requires code flow and bounded positive integer lifetimes', () => {
  const common = { store: createMemoryStore(), resource: 'urn:test',
    clients: { async findClient() { return null; } }, async authenticateClient() { return false; } };
  // @ts-expect-error JavaScript callers must also be rejected when code flow is absent.
  assert.throws(() => createAuthorizationServer({ ...common, refresh: {} }), TypeError);
  for (const refresh of [{ tokenTtl: 0 }, { familyTtl: -1 }, { tokenTtl: 1.1 },
    { familyTtl: Number.NaN }, { familyTtl: 31_536_001 }, { tokenTtl: 20, familyTtl: 10 }]) {
    assert.throws(() => createAuthorizationServer({ ...common, authorization: {}, refresh }), TypeError);
  }
});

test('a short refresh family caps the default idle lifetime', async () => {
  const f = fixture({ refresh: { familyTtl: day } });
  try {
    const first = pair((await issued(f.server)).response);
    const record = await f.store.findRefreshToken(hash(first.refresh));
    assert.equal(record?.expiresAt, initialTime + day * 1_000);
    assert.equal(record?.expiresAt, record?.familyExpiresAt);
  } finally { await f.server.close(); }
});

test('a failing clock after rotation cannot discard the committed successor or emit a rejection', async () => {
  const memory = createMemoryStore();
  const events: string[] = [];
  let broken = false;
  let lateReads = 0;
  const f = fixture({
    clock() {
      if (broken) { lateReads++; throw new Error('clock offline'); }
      return initialTime;
    },
    logger: { event(event) { events.push(event.name); } },
  }, { store: { ...memory, async rotateRefreshToken(input, operation) {
    const result = await memory.rotateRefreshToken(input, operation);
    broken = result === 'issued';
    return result;
  } } });
  try {
    const first = pair((await issued(f.server)).response);
    events.length = 0;
    const next = pair(await f.server.token(refreshRequest(first.refresh)));
    assert.deepEqual(events, ['token_issued']);
    assert.equal(lateReads, 0);
    broken = false;
    await valid(f.server, next.access);
    pair(await f.server.token(refreshRequest(next.refresh)));
  } finally { await f.server.close(); }
});

test('every successful refresh rotates the opaque token and retains the same bound grant', async () => {
  const f = fixture();
  const first = pair((await issued(f.server)).response);
  const initial = await f.store.findRefreshToken(hash(first.refresh));
  f.setTime(initialTime + 1000);
  const second = pair(await f.server.token(refreshRequest(first.refresh)));
  assert.notEqual(second.refresh, first.refresh);
  assert.notEqual(second.access, first.access);
  const successor = await f.store.findRefreshToken(hash(second.refresh));
  assert.ok(successor && initial);
  assert.equal(successor.grantId, initial.grantId);
  assert.equal(successor.clientId, initial.clientId);
  assert.equal(successor.subjectId, initial.subjectId);
  assert.equal(successor.resource, initial.resource);
  assert.notEqual(successor.version, initial.version);
  assert.equal(successor.familyExpiresAt, initial.familyExpiresAt);
  assert.equal(successor.expiresAt, initialTime + 1000 + 7 * day * 1000);
  assert.equal((await valid(f.server, second.access)).subjectId, identity.subjectId);
});

test('requested scope narrows only access while replacement refresh preserves RFC 6749 scopes', async () => {
  const f = fixture();
  const first = pair((await issued(f.server)).response);
  const second = pair(await f.server.token(refreshRequest(first.refresh, { scope: 'read' })));
  assert.equal(second.response.body.scope, 'read');
  assert.deepEqual((await valid(f.server, second.access)).scopes, ['read']);
  assert.deepEqual((await f.store.findRefreshToken(hash(second.refresh)))?.scopes, ['read', 'write']);
  const third = pair(await f.server.token(refreshRequest(second.refresh)));
  assert.equal(third.response.body.scope, 'read write');
  assert.deepEqual((await valid(f.server, third.access)).scopes, ['read', 'write']);
});

test('invalid or excessive scope does not consume the valid refresh token', async () => {
  const f = fixture();
  const first = pair((await issued(f.server)).response);
  for (const scope of ['admin', 'read admin', 'read\twrite', 'read  write']) {
    error(await f.server.token(refreshRequest(first.refresh, { scope })), 'invalid_scope');
  }
  pair(await f.server.token(refreshRequest(first.refresh, { scope: 'read' })));
});

test('current registration can restrict refresh grants and allowed scopes without causing replay revocation', async () => {
  const f = fixture();
  const first = pair((await issued(f.server)).response);
  f.registered.set(publicClient.id, { ...publicClient, grantTypes: ['authorization_code'] });
  error(await f.server.token(refreshRequest(first.refresh)), 'unauthorized_client');
  await valid(f.server, first.access);
  f.registered.set(publicClient.id, { ...publicClient, scopes: ['read'] });
  const rejected = await f.server.token(refreshRequest(first.refresh, { scope: 'write' }));
  assert.notEqual(rejected.status, 200);
  await valid(f.server, first.access);
  f.registered.set(publicClient.id, publicClient);
  pair(await f.server.token(refreshRequest(first.refresh)));
});

test('confidential refresh requires its registered client authentication method', async () => {
  const f = fixture();
  const first = pair((await issued(f.server, confidentialClient.id)).response);
  error(await f.server.token(refreshRequest(first.refresh, { client_id: confidentialClient.id })), 'invalid_client');
  error(await f.server.token(refreshRequest(first.refresh, {}, basic(confidentialClient.id, 'wrong'))), 'invalid_client', 401);
  const second = pair(await f.server.token(refreshRequest(first.refresh, {}, basic())));
  const third = pair(await f.server.token(refreshRequest(second.refresh, {
    client_id: confidentialClient.id, client_secret: 'client-secret',
  })));
  assert.equal((await valid(f.server, third.access)).clientId, confidentialClient.id);
});

test('public refresh cannot authenticate with a body secret or Basic credentials', async () => {
  const f = fixture();
  const first = pair((await issued(f.server)).response);
  error(await f.server.token(refreshRequest(first.refresh, { client_secret: 'client-secret' })), 'invalid_client');
  error(await f.server.token(refreshRequest(first.refresh, { client_id: undefined }, basic(publicClient.id))), 'invalid_client', 401);
  pair(await f.server.token(refreshRequest(first.refresh)));
});

test('wrong client and tenant cannot use or revoke a refresh family', async () => {
  const tenantClient = { ...publicClient, tenantId: 'tenant-a' };
  const tenantOther = { ...otherClient, tenantId: 'tenant-a' };
  const f = fixture({ clients: { async findClient(id) {
    return id === tenantClient.id ? tenantClient : id === tenantOther.id ? tenantOther : null;
  } } });
  const ctx = { tenantId: 'tenant-a' };
  const first = pair((await issued(f.server, publicClient.id, ctx)).response);
  error(await f.server.token(refreshRequest(first.refresh, { client_id: otherClient.id }, undefined, ctx)), 'invalid_grant');
  assert.notEqual((await f.server.token(refreshRequest(first.refresh, {}, undefined, { tenantId: 'tenant-b' }))).status, 200);
  await valid(f.server, first.access, ctx);
  pair(await f.server.token(refreshRequest(first.refresh, {}, undefined, ctx)));
});

test('invalid proofs for a consumed refresh cannot revoke the legitimate successor', async () => {
  const f = fixture({ clients: { async findClient(id, ctx) {
    const registered = [publicClient, confidentialClient, otherClient].find(client => client.id === id);
    return registered ? { ...registered, ...(ctx.tenantId === undefined ? {} : { tenantId: ctx.tenantId }) } : null;
  } } });
  const tenant = { tenantId: 'tenant-a' };
  const first = pair((await issued(f.server, publicClient.id, tenant)).response);
  const second = pair(await f.server.token(refreshRequest(first.refresh, {}, undefined, tenant)));
  error(await f.server.token(refreshRequest(first.refresh, { client_id: otherClient.id }, undefined, tenant)), 'invalid_grant');
  error(await f.server.token(refreshRequest(first.refresh, {}, undefined, { tenantId: 'tenant-b' })), 'invalid_grant');
  await valid(f.server, second.access, tenant);
  pair(await f.server.token(refreshRequest(second.refresh, {}, undefined, tenant)));

  const confidential = pair((await issued(f.server, confidentialClient.id)).response);
  const successor = pair(await f.server.token(refreshRequest(confidential.refresh, {}, basic())));
  error(await f.server.token(refreshRequest(confidential.refresh, {}, basic(confidentialClient.id, 'wrong'))), 'invalid_client', 401);
  await valid(f.server, successor.access);
  pair(await f.server.token(refreshRequest(successor.refresh, {}, basic())));
});

test('valid replay revokes the entire family including newer refresh descendants and access tokens', async () => {
  const f = fixture();
  const first = pair((await issued(f.server)).response);
  const second = pair(await f.server.token(refreshRequest(first.refresh)));
  const third = pair(await f.server.token(refreshRequest(second.refresh)));
  error(await f.server.token(refreshRequest(first.refresh)), 'invalid_grant');
  await revoked(f.server, first.access);
  await revoked(f.server, second.access);
  await revoked(f.server, third.access);
  error(await f.server.token(refreshRequest(third.refresh)), 'invalid_grant');
});

test('expired consumed refresh still detects replay and revokes a live descendant', async () => {
  const f = fixture({ refresh: { tokenTtl: 10, familyTtl: 100 } });
  const first = pair((await issued(f.server)).response);
  f.setTime(initialTime + 9000);
  const second = pair(await f.server.token(refreshRequest(first.refresh)));
  f.setTime(initialTime + 10_001);
  error(await f.server.token(refreshRequest(first.refresh)), 'invalid_grant');
  await revoked(f.server, second.access);
  error(await f.server.token(refreshRequest(second.refresh)), 'invalid_grant');
});

test('unused refresh expiration is exact and rotations never extend the family absolute deadline', async () => {
  const expired = fixture({ refresh: { tokenTtl: 2, familyTtl: 10 } });
  const unused = pair((await issued(expired.server)).response);
  expired.setTime(initialTime + 2000);
  error(await expired.server.token(refreshRequest(unused.refresh)), 'invalid_grant');

  const f = fixture({ refresh: { tokenTtl: 7, familyTtl: 10 } });
  const first = pair((await issued(f.server)).response);
  f.setTime(initialTime + 6000);
  const second = pair(await f.server.token(refreshRequest(first.refresh)));
  const record = await f.store.findRefreshToken(hash(second.refresh));
  assert.ok(record);
  assert.equal(record.familyExpiresAt, initialTime + 10_000);
  assert.equal(record.expiresAt, record.familyExpiresAt);
  f.setTime(initialTime + 9999);
  const third = pair(await f.server.token(refreshRequest(second.refresh)));
  assert.equal((await f.store.findRefreshToken(hash(third.refresh)))?.expiresAt, initialTime + 10_000);
  f.setTime(initialTime + 10_000);
  error(await f.server.token(refreshRequest(third.refresh)), 'invalid_grant');
});

test('expiry is rechecked atomically after asynchronous refresh policy/lifetime work', async () => {
  let f!: ReturnType<typeof fixture>;
  f = fixture({ refresh: { tokenTtl: 1, familyTtl: 10 }, policy: {
    async accessTokenLifetime(input) {
      if (input.grantType === 'refresh_token') f.setTime(initialTime + 1000);
      return 60;
    },
  } });
  const first = pair((await issued(f.server)).response);
  error(await f.server.token(refreshRequest(first.refresh)), 'invalid_grant');
  const old = await f.store.findRefreshToken(hash(first.refresh));
  assert.ok(old);
});

test('refresh policy may narrow access but cannot expand scope or change replacement refresh authority', async () => {
  const f = fixture({ policy: { async authorizeRefreshToken() { return { scopes: ['read'] }; } } });
  const first = pair((await issued(f.server)).response);
  const second = pair(await f.server.token(refreshRequest(first.refresh)));
  assert.equal(second.response.body.scope, 'read');
  assert.deepEqual((await f.store.findRefreshToken(hash(second.refresh)))?.scopes, ['read', 'write']);
  const excessive = fixture({ policy: { async authorizeRefreshToken() { return { scopes: ['admin'] }; } } });
  const other = pair((await issued(excessive.server)).response);
  error(await excessive.server.token(refreshRequest(other.refresh)), 'server_error', 500);
  await valid(excessive.server, other.access);
});

test('separate code grants for one user and client have independent families', async () => {
  const f = fixture();
  const first = pair((await issued(f.server)).response);
  const other = pair((await issued(f.server)).response);
  const second = pair(await f.server.token(refreshRequest(first.refresh)));
  error(await f.server.token(refreshRequest(first.refresh)), 'invalid_grant');
  await revoked(f.server, second.access);
  await valid(f.server, other.access);
  pair(await f.server.token(refreshRequest(other.refresh)));
});

test('two providers sharing one store rotate once and the concurrent loser revokes the winning family', async () => {
  const shared = createMemoryStore() as RefreshTokenStore;
  const firstServer = fixture({}, { store: shared });
  const secondServer = fixture({}, { store: shared });
  const initial = pair((await issued(firstServer.server)).response);
  const results = await Promise.all([
    firstServer.server.token(refreshRequest(initial.refresh)), secondServer.server.token(refreshRequest(initial.refresh)),
  ]);
  assert.deepEqual(results.map(result => result.status).sort(), [200, 400]);
  const winner = pair(results.find(result => result.status === 200)!);
  error(results.find(result => result.status !== 200)!, 'invalid_grant');
  await revoked(firstServer.server, winner.access);
  error(await secondServer.server.token(refreshRequest(winner.refresh)), 'invalid_grant');
});

test('trusted explicit grant revocation invalidates refresh and linked access tokens only', async () => {
  const f = fixture();
  const first = pair((await issued(f.server)).response);
  const other = pair((await issued(f.server)).response);
  const auth = await valid(f.server, first.access);
  await f.store.revokeGrant({ grantId: auth.grantId, clientId: auth.clientId });
  await revoked(f.server, first.access);
  error(await f.server.token(refreshRequest(first.refresh)), 'invalid_grant');
  await valid(f.server, other.access);
});

test('failed atomic initial issuance leaves code redeemable and never returns partial credentials', async () => {
  const memory = createMemoryStore() as RefreshTokenStore;
  let fail = true;
  const store: RefreshTokenStore = { ...memory, async redeemAuthorizationCode(input) {
    if (fail) throw new Error('SQL credential=private internal.db');
    return memory.redeemAuthorizationCode(input);
  } };
  const f = fixture({ store });
  const initial = await issued(f.server);
  error(initial.response, 'server_error', 500);
  assert.equal(initial.response.body.refresh_token, undefined);
  assert.equal(initial.response.body.access_token, undefined);
  assert.equal(JSON.stringify(initial.response).includes('credential='), false);
  fail = false;
  pair(await f.server.token(initial.codeRequest));
});

test('failed refresh commit does not consume the old token and errors never expose raw tokens', async () => {
  const memory = createMemoryStore() as RefreshTokenStore;
  let fail = true;
  const store: RefreshTokenStore = { ...memory, async rotateRefreshToken(input) {
    if (fail) throw new Error('SQL refresh=' + input.tokenHash + ' password=private');
    return memory.rotateRefreshToken(input);
  } };
  const f = fixture({ store });
  const first = pair((await issued(f.server)).response);
  const failed = await f.server.token(refreshRequest(first.refresh));
  error(failed, 'server_error', 500);
  assert.equal(failed.body.access_token, undefined);
  assert.equal(failed.body.refresh_token, undefined);
  assert.equal(JSON.stringify(failed).includes(first.refresh), false);
  assert.equal(JSON.stringify(failed).includes('password='), false);
  await valid(f.server, first.access);
  fail = false;
  pair(await f.server.token(refreshRequest(first.refresh)));
});

test('a refresh-hash collision rolls back initial code redemption without damaging another family', async () => {
  const memory = createMemoryStore() as RefreshTokenStore;
  let collidingHash: string | undefined;
  let attemptedAccessHash: string | undefined;
  const store: RefreshTokenStore = { ...memory, async redeemAuthorizationCode(input) {
    if (collidingHash && input.refreshToken) {
      attemptedAccessHash = input.accessToken.tokenHash;
      return memory.redeemAuthorizationCode({ ...input, refreshToken: { ...input.refreshToken, tokenHash: collidingHash } });
    }
    return memory.redeemAuthorizationCode(input);
  } };
  const f = fixture({ store });
  const existing = pair((await issued(f.server)).response);
  collidingHash = hash(existing.refresh);
  const failed = await issued(f.server);
  error(failed.response, 'server_error', 500);
  assert.ok(attemptedAccessHash);
  assert.equal(await memory.findAccessToken(attemptedAccessHash), null);
  await valid(f.server, existing.access);
  collidingHash = undefined;
  pair(await f.server.token(failed.codeRequest));
  pair(await f.server.token(refreshRequest(existing.refresh)));
});

test('a successor collision rolls back refresh consumption and its proposed access token', async () => {
  const memory = createMemoryStore() as RefreshTokenStore;
  let collide = true;
  let proposedAccessHash: string | undefined;
  const store: RefreshTokenStore = { ...memory, async rotateRefreshToken(input) {
    if (collide) {
      proposedAccessHash = input.accessToken.tokenHash;
      return memory.rotateRefreshToken({ ...input, refreshToken: { ...input.refreshToken, tokenHash: input.tokenHash } });
    }
    return memory.rotateRefreshToken(input);
  } };
  const f = fixture({ store });
  const first = pair((await issued(f.server)).response);
  error(await f.server.token(refreshRequest(first.refresh)), 'server_error', 500);
  assert.ok(proposedAccessHash);
  assert.equal(await memory.findAccessToken(proposedAccessHash), null);
  await valid(f.server, first.access);
  collide = false;
  pair(await f.server.token(refreshRequest(first.refresh)));
});

test('refresh parsing rejects missing, duplicate and malformed requests without consuming a real token', async () => {
  const f = fixture();
  const first = pair((await issued(f.server)).response);
  error(await f.server.token(request({ grant_type: 'refresh_token', client_id: publicClient.id })), 'invalid_request');
  error(await f.server.token(refreshRequest('not-a-real-refresh')), 'invalid_grant');
  const input = refreshRequest(first.refresh);
  error(await f.server.token({ ...input, body: input.body + '&refresh_token=' + first.refresh }), 'invalid_request');
  pair(await f.server.token(refreshRequest(first.refresh)));
});
