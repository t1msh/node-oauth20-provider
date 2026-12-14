import test from 'node:test';
import assert from 'node:assert/strict';
import { createAuthorizationServer, OAuthError } from '../src/index.ts';
import type {
  AccessTokenRecord, AccessTokenStore, AuthorizationServer, ClientCredentialsServerOptions,
  BearerRequest, Client, HttpResponse, TokenRequest,
} from '../src/index.ts';
import { createMemoryStore } from '../adapters/storage/memory/store.ts';

const client: Client = {
  id: 'client', type: 'confidential', grantTypes: ['client_credentials'],
  scopes: ['read', 'write'], defaultScopes: ['read'],
  authenticationMethods: ['client_secret_basic', 'client_secret_post'],
};
const secret = 'super-secret';
const initialTime = 1_700_000_000_000;

function basic(id = client.id, password = secret): string {
  return 'Basic ' + Buffer.from(encodeURIComponent(id) + ':' + encodeURIComponent(password)).toString('base64');
}

function request(body = 'grant_type=client_credentials', authorization: string | null = basic()): TokenRequest {
  return {
    method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded', authorization: authorization ?? undefined }, body,
  };
}

function fixture(overrides: Partial<Omit<ClientCredentialsServerOptions, 'revocation'>> = {}) {
  const memory = createMemoryStore();
  const saved: AccessTokenRecord[] = [];
  let now = initialTime;
  const store: AccessTokenStore = {
    async saveAccessToken(record) { saved.push(record); await memory.saveAccessToken(record); },
    findAccessToken: hash => memory.findAccessToken(hash),
  };
  const server = createAuthorizationServer({
    clients: { async findClient(id) { return id === client.id ? client : null; } },
    async authenticateClient(_client, candidate) { return candidate === secret; },
    store, resource: 'https://api.example', clock: () => now, ...overrides,
  });
  return { server, store, saved, setTime(value: number) { now = value; } };
}

function accessToken(response: HttpResponse): string {
  assert.equal(response.status, 200);
  assert.equal(typeof response.body.access_token, 'string');
  return response.body.access_token as string;
}

async function resourceFailure(server: AuthorizationServer, input: BearerRequest): Promise<HttpResponse> {
  try {
    await server.authenticate(input);
  } catch (error) {
    return server.resourceError(error);
  }
  assert.fail('Expected bearer authorization to fail');
}

function assertError(response: HttpResponse, status: number, code: string) {
  assert.equal(response.status, status);
  assert.equal(response.body.error, code);
  assert.equal(response.headers['Cache-Control'], 'no-store');
  assert.equal(response.headers.Pragma, 'no-cache');
}

test('client credentials issues a service token and stores a hash with the actual expiry', async () => {
  const f = fixture();
  const response = await f.server.token(request());
  const raw = accessToken(response);
  assert.ok(raw.length >= 32);
  assert.equal(response.body.token_type, 'Bearer');
  assert.equal(response.body.expires_in, 3600);
  assert.equal(response.body.scope, 'read');
  assert.equal(response.body.refresh_token, undefined);
  assert.equal(response.body.userId, undefined);
  assert.equal(response.headers['Cache-Control'], 'no-store');
  assert.equal(response.headers.Pragma, 'no-cache');
  assert.equal(f.saved.length, 1);
  const stored = f.saved[0]!;
  assert.notEqual(stored.tokenHash, raw);
  assert.equal(stored.clientId, client.id);
  assert.ok(stored.grantId);
  assert.deepEqual(stored.scopes, ['read']);
  assert.equal(stored.issuedAt, initialTime);
  assert.equal(stored.expiresAt, initialTime + 3_600_000);
  assert.equal(JSON.stringify(stored).includes(raw), false);
  const auth = await f.server.authenticate({ headers: { authorization: 'Bearer ' + raw }, requiredScopes: ['read'] });
  assert.equal(auth.clientId, client.id);
  assert.equal(auth.resource, 'https://api.example');
  assert.equal('tokenHash' in auth, false);
});

test('Basic credentials decode form-encoded identifiers and secrets without truncating colons', async () => {
  const specialClient = { ...client, id: 'id:with space+' };
  let seenSecret: string | undefined;
  const f = fixture({
    clients: { async findClient(id) { return id === specialClient.id ? specialClient : null; } },
    async authenticateClient(_client, value) { seenSecret = value; return value === 'p:a+ss word'; },
  });
  accessToken(await f.server.token(request(undefined, basic(specialClient.id, 'p:a+ss word'))));
  assert.equal(seenSecret, 'p:a+ss word');
  accessToken(await f.server.token(request(undefined, basic(specialClient.id, 'p:a+ss word').replace('Basic ', 'Basic   '))));
});

test('body authentication succeeds only when the method is registered for the client', async () => {
  const body = new URLSearchParams({ grant_type: 'client_credentials', client_id: client.id, client_secret: secret }).toString();
  accessToken(await fixture().server.token(request(body, null)));
  const f = fixture({ clients: { async findClient() { return { ...client, authenticationMethods: ['client_secret_basic'] }; } } });
  assertError(await f.server.token(request(body, null)), 400, 'invalid_client');
  assert.equal(f.saved.length, 0);
});

test('invalid client responses distinguish Basic from body authentication', async () => {
  const f = fixture();
  for (const authorization of [basic(client.id, 'incorrect'), basic('unknown')]) {
    const response = await f.server.token(request(undefined, authorization));
    assertError(response, 401, 'invalid_client');
    assert.match(response.headers['WWW-Authenticate']!, /^Basic /);
    assert.equal(JSON.stringify(response.body).includes('incorrect'), false);
  }
  const response = await f.server.token(request('grant_type=client_credentials&client_id=client&client_secret=incorrect', null));
  assertError(response, 400, 'invalid_client');
  assert.equal(response.headers['WWW-Authenticate'], undefined);
  assert.equal(f.saved.length, 0);
});

test('public clients and clients without this grant cannot obtain service tokens', async () => {
  const publicFixture = fixture({ clients: { async findClient() { return { ...client, type: 'public' }; } } });
  const deniedPublic = await publicFixture.server.token(request());
  assert.notEqual(deniedPublic.status, 200);
  assert.equal(publicFixture.saved.length, 0);
  const f = fixture({ clients: { async findClient() { return { ...client, grantTypes: ['authorization_code'] }; } } });
  assertError(await f.server.token(request()), 400, 'unauthorized_client');
  assert.equal(f.saved.length, 0);
});

test('malformed token requests fail once before token persistence', async () => {
  const cases: Array<[string, TokenRequest]> = [
    ['missing grant', request('')],
    ['duplicate grant', request('grant_type=client_credentials&grant_type=client_credentials')],
    ['duplicate unknown parameter', request('grant_type=client_credentials&x=1&x=2')],
    ['bad escape', request('grant_type=client_credentials&scope=%GG')],
    ['mixed authentication', request('grant_type=client_credentials&client_id=client&client_secret=super-secret')],
    ['array authorization', { ...request(), headers: { 'content-type': 'application/x-www-form-urlencoded', authorization: [basic(), basic()] } }],
    ['duplicate authorization headers', { ...request(), headers: { 'content-type': 'application/x-www-form-urlencoded', Authorization: basic(), authorization: basic() } }],
    ['JSON body', { ...request(), headers: { authorization: basic(), 'content-type': 'application/json' }, body: '{"grant_type":"client_credentials"}' }],
    ['non-string body', { ...request(), body: { grant_type: 'client_credentials' } } as unknown as TokenRequest],
  ];
  for (const [label, input] of cases) {
    const f = fixture();
    const response = await f.server.token(input);
    assertError(response, 400, 'invalid_request');
    assert.equal(f.saved.length, 0, label);
  }
});

test('form content type accepts quoted UTF-8, case and MIME whitespace', async () => {
  for (const contentType of [
    'application/x-www-form-urlencoded; charset="UTF-8"',
    'Application/X-WWW-Form-Urlencoded; Charset="utf-8"',
    'application/x-www-form-urlencoded ; charset = UTF-8',
    'application/x-www-form-urlencoded;\tcharset="UTF-8" ',
  ]) {
    const f = fixture();
    const result = await f.server.token({ ...request(), headers: { ...request().headers, 'content-type': contentType } });
    accessToken(result);
    assert.equal(f.saved.length, 1, contentType);
  }
});

test('ambiguous, unsupported or malformed form content types never persist a token', async () => {
  for (const contentType of [
    'application/x-www-form-urlencoded; charset=utf-8; charset=utf-8',
    'application/x-www-form-urlencoded; charset=utf-8; charset=ascii',
    'application/x-www-form-urlencoded; charset="UTF-16"',
    'application/x-www-form-urlencoded; charset="UTF-8',
    'application/x-www-form-urlencoded; charset="UTF-8"junk',
    'application/x-www-form-urlencoded; unknown=value',
    'application/x-www-form-urlencoded;',
    'application/x-www-form-urlencoded\r\n; charset=utf-8',
  ]) {
    const f = fixture();
    const result = await f.server.token({ ...request(), headers: { ...request().headers, 'content-type': contentType } });
    assertError(result, 400, 'invalid_request');
    assert.equal(f.saved.length, 0, contentType);
  }
  const f = fixture();
  assertError(await f.server.token({ ...request(), headers: { ...request().headers,
    'content-type': ['application/x-www-form-urlencoded', 'application/x-www-form-urlencoded'],
  } }), 400, 'invalid_request');
  assert.equal(f.saved.length, 0);
});

test('missing credentials and unsupported grants do not issue tokens', async () => {
  const f = fixture();
  assertError(await f.server.token(request(undefined, null)), 400, 'invalid_client');
  for (const grant of ['password', 'implicit', 'authorization_code', 'refresh_token', 'unknown']) {
    assertError(await f.server.token(request('grant_type=' + grant)), 400, 'unsupported_grant_type');
  }
  assert.equal(f.saved.length, 0);
});

test('scope grammar and the client whitelist are enforced at runtime', async () => {
  for (const value of ['admin', 'read\twrite', 'read  write', '"read"', 'read\\write']) {
    const f = fixture();
    const response = await f.server.token(request(new URLSearchParams({ grant_type: 'client_credentials', scope: value }).toString()));
    assertError(response, 400, 'invalid_scope');
    assert.equal(f.saved.length, 0);
  }
  const f = fixture();
  const response = await f.server.token(request('grant_type=client_credentials&scope=write%20read'));
  assert.equal(response.body.scope, 'write read');
});

test('an absent default scope does not silently grant all registered scopes', async () => {
  const { defaultScopes: _default, ...withoutDefault } = client;
  const f = fixture({ clients: { async findClient() { return withoutDefault; } } });
  assert.equal((await f.server.token(request())).body.scope, '');
  assert.deepEqual(f.saved[0]!.scopes, []);
});

test('empty form values are omitted after duplicate detection', async () => {
  const f = fixture();
  const response = await f.server.token(request('grant_type=client_credentials&scope=&resource=&client_id=&client_secret='));
  accessToken(response);
  assert.equal(response.body.scope, 'read');
  assert.deepEqual(f.saved[0]!.scopes, ['read']);
  assertError(await f.server.token(request('grant_type=client_credentials&scope=&scope=')), 400, 'invalid_request');
  assertError(await f.server.token(request('grant_type=client_credentials&scope=&scope=read')), 400, 'invalid_request');
});

test('malformed scope entries in client configuration are server errors', async () => {
  for (const value of ['read read', 'read write', 'bad\nscope', '']) {
    const f = fixture({ clients: {
      async findClient() { return { ...client, scopes: [value], defaultScopes: [value] }; },
    } });
    assertError(await f.server.token(request()), 500, 'server_error');
    assert.equal(f.saved.length, 0);
  }
  const invalidDefault = fixture({ clients: {
    async findClient() { return { ...client, defaultScopes: ['admin'] }; },
  } });
  assertError(await invalidDefault.server.token(request()), 500, 'server_error');
  assert.equal(invalidDefault.saved.length, 0);
});

test('malformed scope entries returned by policy are server errors', async () => {
  for (const value of ['read read', 'read write', 'bad\nscope', '']) {
    const f = fixture({ policy: { async authorizeClientCredentials() { return { scopes: [value] }; } } });
    assertError(await f.server.token(request()), 500, 'server_error');
    assert.equal(f.saved.length, 0);
  }
});

test('server policy can narrow scope and choose a bounded TTL; client ttl has no effect', async () => {
  const f = fixture({
    policy: {
      async authorizeClientCredentials() { return { scopes: ['read'] }; },
      async accessTokenLifetime(input) { assert.deepEqual(input.scopes, ['read']); return 60; },
    },
  });
  const response = await f.server.token(request('grant_type=client_credentials&scope=read%20write&ttl=999999'));
  assert.equal(response.body.scope, 'read');
  assert.equal(response.body.expires_in, 60);
  assert.equal(f.saved[0]!.expiresAt, initialTime + 60_000);
  const other = fixture();
  assert.equal((await other.server.token(request('grant_type=client_credentials&ttl=999999'))).body.expires_in, 3600);
});

test('policy cannot expand scope or produce an invalid lifetime', async () => {
  const widened = fixture({ policy: { async authorizeClientCredentials() { return { scopes: ['read', 'write'] }; } } });
  assertError(await widened.server.token(request('grant_type=client_credentials&scope=read')), 500, 'server_error');
  assert.equal(widened.saved.length, 0);
  for (const ttl of [0, -1, Number.NaN, Number.POSITIVE_INFINITY, 1.5, 3601]) {
    const f = fixture({ policy: { async accessTokenLifetime() { return ttl; } } });
    assertError(await f.server.token(request()), 500, 'server_error');
    assert.equal(f.saved.length, 0);
  }
});

test('an explicit policy denial stops issuance', async () => {
  const f = fixture({ policy: { async authorizeClientCredentials() { throw new OAuthError('access_denied'); } } });
  assertError(await f.server.token(request()), 400, 'access_denied');
  assert.equal(f.saved.length, 0);
});

test('storage and application exceptions become safe server errors', async () => {
  const internal = new Error('SQL password=super-secret db.internal stack-details');
  const failureOptions: Array<Partial<Omit<ClientCredentialsServerOptions, 'revocation'>>> = [
    { clients: { async findClient() { throw internal; } } },
    { authenticateClient: () => { throw internal; } },
    { policy: { async authorizeClientCredentials() { throw internal; } } },
    { store: { async saveAccessToken() { throw internal; }, async findAccessToken() { return null; } } },
  ];
  for (const options of failureOptions) {
    const f = fixture(options);
    const response = await f.server.token(request());
    assertError(response, 500, 'server_error');
    assert.equal(JSON.stringify(response).includes(internal.message), false);
    assert.equal(JSON.stringify(response).includes(secret), false);
  }
});

test('missing, unknown, malformed and insufficient bearer credentials have distinct responses', async () => {
  const f = fixture();
  const missing = await resourceFailure(f.server, { headers: {} });
  assert.equal(missing.status, 401);
  assert.equal(missing.headers['WWW-Authenticate'], 'Bearer');
  assert.deepEqual(missing.body, {});
  const unknown = await resourceFailure(f.server, { headers: { authorization: 'Bearer unknown' } });
  assertError(unknown, 401, 'invalid_token');
  assert.match(unknown.headers['WWW-Authenticate']!, /invalid_token/);
  for (const input of [
    { headers: { authorization: 'Bearer' } },
    { headers: { authorization: 'Bearer first second' } },
    { headers: {}, query: 'access_token=token' },
    { headers: { authorization: ['Bearer first', 'Bearer second'] } },
  ]) {
    assertError(await resourceFailure(f.server, input), 400, 'invalid_request');
  }
  const token = accessToken(await f.server.token(request()));
  const insufficient = await resourceFailure(f.server, { headers: { authorization: 'Bearer ' + token }, requiredScopes: ['write'] });
  assertError(insufficient, 403, 'insufficient_scope');
  assert.match(insufficient.headers['WWW-Authenticate']!, /insufficient_scope/);
});

test('expiry is enforced at the exact stored boundary, independently of storage cleanup', async () => {
  const f = fixture({ accessTokenTtl: 1 });
  const token = accessToken(await f.server.token(request()));
  f.setTime(initialTime + 999);
  await f.server.authenticate({ headers: { authorization: 'Bearer ' + token } });
  f.setTime(initialTime + 1000);
  assertError(await resourceFailure(f.server, { headers: { authorization: 'Bearer ' + token } }), 401, 'invalid_token');
});

test('tenant and resource bindings prevent cross-context use of an access token', async () => {
  const tenantClient = { ...client, tenantId: 'tenant-a' };
  const f = fixture({ clients: { async findClient() { return tenantClient; } } });
  const token = accessToken(await f.server.token({ ...request(), context: { tenantId: 'tenant-a' } }));
  await f.server.authenticate({ headers: { authorization: 'Bearer ' + token }, context: { tenantId: 'tenant-a' } });
  for (const extra of [
    { context: { tenantId: 'tenant-b' } },
    { context: {} },
    { context: { tenantId: 'tenant-a' }, resource: 'https://other.example' },
  ]) {
    assertError(await resourceFailure(f.server, { headers: { authorization: 'Bearer ' + token }, ...extra }), 401, 'invalid_token');
  }
  const denied = await f.server.token({ ...request(), context: { tenantId: 'tenant-b' } });
  assert.notEqual(denied.status, 200);
});

test('parallel requests and provider instances have independent token contexts', async () => {
  const f = fixture();
  const responses = await Promise.all(Array.from({ length: 12 }, (_, index) => f.server.token(request('grant_type=client_credentials&scope=' + (index % 2 ? 'write' : 'read')))));
  const tokens = responses.map(accessToken);
  assert.equal(new Set(tokens).size, tokens.length);
  const contexts = await Promise.all(tokens.map(token => f.server.authenticate({ headers: { authorization: 'Bearer ' + token } })));
  for (let index = 0; index < contexts.length; index++) {
    assert.deepEqual(contexts[index]!.scopes, [index % 2 ? 'write' : 'read']);
  }
  const other = fixture();
  assertError(await resourceFailure(other.server, { headers: { authorization: 'Bearer ' + tokens[0] } }), 401, 'invalid_token');
});

test('audit events occur only after persistence and do not expose credentials', async () => {
  let persisted = false;
  const events: unknown[] = [];
  const f = fixture({
    store: {
      async saveAccessToken() { persisted = true; },
      async findAccessToken() { return null; },
    },
    logger: { event(event) { assert.equal(persisted, true); events.push(event); } },
  });
  const token = accessToken(await f.server.token({ ...request(), context: { requestId: 'request-1' } }));
  assert.equal(events.length, 1);
  const serialized = JSON.stringify(events);
  assert.ok(serialized.includes('request-1'));
  assert.equal(serialized.includes(secret), false);
  assert.equal(serialized.includes(token), false);
  assert.equal(serialized.includes('authorization'), false);
  for (const event of [() => { throw new Error('logging unavailable'); }, async () => { throw new Error('logging unavailable'); }]) {
    accessToken(await fixture({ logger: { event } }).server.token(request()));
  }
});

test('a short maximum caps the implicit access lifetime and still rejects an explicit overrun', async () => {
  const f = fixture({ maxAccessTokenTtl: 300 });
  try {
    assert.equal((await f.server.token(request())).body.expires_in, 300);
    assert.throws(() => fixture({ maxAccessTokenTtl: 300, accessTokenTtl: 301 }), TypeError);
  } finally { await f.server.close(); }
});

test('JavaScript configuration fails at setup when required storage capabilities are missing', () => {
  const base = { resource: 'urn:demo', clients: { async findClient() { return client; } },
    async authenticateClient() { return false; } };
  const store: AccessTokenStore = { async saveAccessToken() {}, async findAccessToken() { return null; } };
  // @ts-expect-error A JavaScript caller may supply an incomplete access store.
  assert.throws(() => createAuthorizationServer({ ...base, store: {} }), /AccessTokenStore/);
  // @ts-expect-error A JavaScript caller may supply an access-only store for authorization.
  assert.throws(() => createAuthorizationServer({ ...base, store, authorization: {} }), /AuthorizationCodeStore/);
  // @ts-expect-error A JavaScript caller may enable rotation without the corresponding methods.
  assert.throws(() => createAuthorizationServer({ ...base, store, authorization: {}, refresh: {} }), /RefreshTokenStore/);
});

test('a clock failure after saving a service token uses elapsed time for the response', async () => {
  let committed = false;
  const f = fixture({ clock() {
    if (committed) throw new Error('clock offline');
    return initialTime;
  }, store: { ...createMemoryStore(), async saveAccessToken() { committed = true; } } });
  try {
    const result = await f.server.token(request());
    accessToken(result);
    assert.ok(Number(result.body.expires_in) > 0);
  } finally { await f.server.close(); }
});

test('a slow save cannot return a service token that already expired', async () => {
  let now = initialTime;
  const events: string[] = [];
  const f = fixture({
    clock: () => now, accessTokenTtl: 1,
    store: { async saveAccessToken() { now += 1_000; }, async findAccessToken() { return null; } },
    logger: { event(event) { events.push(event.name); } },
  });
  try {
    const result = await f.server.token(request());
    assertError(result, 500, 'server_error');
    assert.equal(result.body.access_token, undefined);
    assert.deepEqual(events, ['token_rejected']);
  } finally { await f.server.close(); }
});

test('concurrent callers share one failed init and one successful retry', async () => {
  let attempts = 0;
  const f = fixture({ store: { ...createMemoryStore(), async init() {
    attempts++;
    if (attempts === 1) throw new Error('temporarily unavailable');
  } } });
  try {
    const first = await Promise.allSettled([f.server.ready(), f.server.ready()]);
    assert.deepEqual(first.map(result => result.status), ['rejected', 'rejected']);
    await Promise.all([f.server.ready(), f.server.ready()]);
    accessToken(await f.server.token(request()));
    assert.equal(attempts, 2);
  } finally { await f.server.close(); }
});

test('ready initializes storage once and close waits for accepted operations', async () => {
  let inits = 0;
  let closes = 0;
  let saveEntered!: () => void;
  let finishSave!: () => void;
  const entered = new Promise<void>(resolve => { saveEntered = resolve; });
  const saving = new Promise<void>(resolve => { finishSave = resolve; });
  const f = fixture({ store: {
    async init() { inits++; },
    async saveAccessToken() { saveEntered(); await saving; },
    async findAccessToken() { return null; },
    async close() { closes++; },
  } });
  await Promise.all([f.server.ready(), f.server.ready()]);
  assert.equal(inits, 1);
  const issuing = f.server.token(request());
  await entered;
  const closing = f.server.close();
  assert.equal(closes, 0);
  assertError(await f.server.token(request()), 500, 'server_error');
  finishSave();
  accessToken(await issuing);
  await Promise.all([closing, f.server.close()]);
  assert.equal(closes, 1);
  assertError(await resourceFailure(f.server, { headers: { authorization: 'Bearer token' } }), 500, 'server_error');
});
