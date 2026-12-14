import assert from 'node:assert/strict';
import test from 'node:test';
import { createAuthorizationServer } from '../src/index.ts';
import { createMemoryStore } from '../adapters/storage/memory/store.ts';
import { createSqliteStore } from '../adapters/storage/sqlite/store.ts';
import { begin, browserQuery, codeRequest, fixture, identity, issuer, pair, post, resource, rotate } from './fixtures/management.ts';

const minimal = {
  resource, clients: { async findClient() { return null; } }, async authenticateClient() { return false; },
};

test('discovery identifies the exact issuer, places the well-known suffix before its path and lists enabled grants', async () => {
  const { core } = fixture({ endpointPaths: { token: '/api/v1/token' } });
  try {
    assert.equal(core.issuer, issuer);
    assert.deepEqual(core.endpoints, {
      metadata: '/.well-known/oauth-authorization-server/org', token: '/api/v1/token',
      authorization: '/org/authorize', revocation: '/org/revoke', introspection: '/org/introspect',
    });
    const discovery = core.metadata();
    assert.equal(discovery.status, 200);
    assert.equal(discovery.headers['Content-Type'], 'application/json');
    assert.equal(discovery.body.issuer, issuer);
    assert.equal(discovery.body.token_endpoint, 'https://auth.example/api/v1/token');
    assert.equal(discovery.body.authorization_endpoint, issuer + 'authorize');
    assert.equal(discovery.body.revocation_endpoint, issuer + 'revoke');
    assert.equal(discovery.body.introspection_endpoint, issuer + 'introspect');
    assert.equal(discovery.body.authorization_response_iss_parameter_supported, true);
    assert.deepEqual(discovery.body.grant_types_supported, ['client_credentials', 'authorization_code', 'refresh_token']);
    assert.deepEqual(discovery.body.response_types_supported, ['code']);
    assert.deepEqual(discovery.body.code_challenge_methods_supported, ['S256']);
    assert.deepEqual(discovery.body.introspection_endpoint_auth_methods_supported, ['client_secret_basic', 'client_secret_post']);
    assert.ok(Object.isFrozen(discovery.body.grant_types_supported));
    assert.equal(JSON.stringify(discovery.body).includes('clientIds'), false);
  } finally { await core.close(); }
});

test('metadata stays available without storage and omits disabled endpoints', async () => {
  let attempts = 0;
  const core = createAuthorizationServer({ ...minimal, issuer: 'https://auth.example',
    store: { ...createMemoryStore(), async init() { attempts++; throw new Error('offline'); } } });
  try {
    const { body } = core.metadata();
    assert.equal(core.endpoints.metadata, '/.well-known/oauth-authorization-server');
    assert.equal(body.token_endpoint, 'https://auth.example/token');
    assert.deepEqual(body.response_types_supported, []);
    assert.deepEqual(body.grant_types_supported, ['client_credentials']);
    for (const key of ['authorization_endpoint', 'revocation_endpoint', 'introspection_endpoint',
      'code_challenge_methods_supported', 'authorization_response_iss_parameter_supported']) {
      assert.equal(Object.hasOwn(body, key), false);
    }
    const input = post({ token: 'missing' }, 'api');
    assert.equal((await core.revoke(input)).status, 404);
    assert.equal((await core.introspect(input)).status, 404);
    assert.equal(attempts, 0);
  } finally { await core.close(); }
  const embedded = createAuthorizationServer({ ...minimal, store: createMemoryStore() });
  assert.equal(embedded.metadata().status, 404);
  await embedded.close();
});

test('invalid issuer, ambiguous endpoint paths and missing store capabilities fail at setup', () => {
  for (const value of ['http://auth.example', 'https://user@auth.example', 'https://auth.example?x=1',
    'https://auth.example#', 'https://auth.example/a/../b', 'https:///missing', 'relative', '']) {
    assert.throws(() => fixture({ issuer: value }), TypeError);
  }
  for (const token of ['//host.example/x', 'relative', '/x?query', '/x#frag', '/a/../b', '/org/introspect']) {
    assert.throws(() => fixture({ endpointPaths: { token } }), TypeError);
  }
  assert.throws(() => fixture({ introspection: { clientIds: [] } }), TypeError);
  // @ts-expect-error Runtime validation also covers JavaScript callers.
  assert.throws(() => createAuthorizationServer({ ...minimal, revocation: true,
    store: { async saveAccessToken() {}, async findAccessToken() { return null; } } }), /revokeGrant/);
  const { findActiveRefreshToken: _ignored, ...withoutStatus } = createMemoryStore();
  // @ts-expect-error A replay lookup alone cannot determine refresh activity.
  assert.throws(() => fixture({ store: withoutStatus }), /findActiveRefreshToken/);
});

test('each trusted success, denial and validation redirect carries exactly one configured iss', async () => {
  const { core } = fixture();
  try {
    const approved = await core.decide(await begin(core));
    const input = await begin(core);
    const denied = await core.decide({ ...input, body: input.body.replace('approve', 'deny') });
    const malformed = await core.authorize({ identity, query: browserQuery().replace('S256', 'plain') });
    assert.ok('status' in malformed);
    for (const result of [approved, denied, malformed]) {
      assert.equal(result.status, 302);
      const url = new URL(result.headers.Location!);
      assert.deepEqual(url.searchParams.getAll('iss'), [issuer]);
      assert.equal(url.searchParams.get('state'), 'original + state');
      assert.ok(url.search.startsWith('?view=A%20B&'));
    }
    const unknown = await core.authorize({ identity, query: browserQuery().replace('browser', 'unknown') });
    assert.ok('status' in unknown && !unknown.headers.Location);
  } finally { await core.close(); }
});

test('issuers sharing a database and resource cannot use one another’s pending decisions, codes or tokens', async () => {
  const store = createMemoryStore();
  const a = fixture({ store }).core;
  const b = fixture({ store, issuer: 'https://auth.example/another' }).core;
  try {
    const pending = await begin(a);
    assert.equal((await b.decide(pending)).status, 400);
    assert.equal((await a.decide(pending)).status, 302);
    const exchange = await codeRequest(a);
    assert.equal((await b.token(exchange)).body.error, 'invalid_grant');
    const issued = pair(await a.token(exchange));
    await assert.rejects(b.authenticate({ headers: { authorization: 'Bearer ' + issued.access } }));
    assert.equal((await b.token(rotate(issued.refresh))).body.error, 'invalid_grant');
    for (const token of [issued.access, issued.refresh]) {
      assert.deepEqual((await b.introspect(post({ token }, 'api'))).body, { active: false });
      await b.revoke(post({ token, client_id: 'browser' }));
      assert.equal((await a.introspect(post({ token }, 'api'))).body.active, true);
    }
    pair(await a.token(rotate(issued.refresh)));
  } finally { await a.close(); await b.close(); }
});

test('a configured issuer rejects tokens from an issuer-less server sharing its store', async () => {
  const store = createMemoryStore();
  const legacy = createAuthorizationServer({
    ...minimal, store,
    clients: { async findClient(id) { return { id, type: 'confidential', grantTypes: ['client_credentials'],
      authenticationMethods: ['client_secret_basic'], scopes: ['read'] }; } },
    async authenticateClient() { return true; },
  });
  const configured = fixture({ store, clock: Date.now }).core;
  try {
    const result = await legacy.token(post({ grant_type: 'client_credentials' }, 'owner'));
    const token = result.body.access_token;
    assert.ok(typeof token === 'string');
    const request = { headers: { authorization: 'Bearer ' + token } };
    await assert.rejects(configured.authenticate(request));
    assert.deepEqual((await configured.introspect(post({ token }, 'api'))).body, { active: false });
    await configured.revoke(post({ token }, 'owner'));
    assert.equal((await legacy.authenticate(request)).clientId, 'owner');
  } finally { await configured.close(); await legacy.close(); }
});

test('SQLite remembers consent separately for each issuer and identifies auto-approval redirects', async () => {
  const store = createSqliteStore({ filename: ':memory:', clock: () => 1_800_000_000_000 });
  const common = { store, authorization: { consentStore: store } };
  const a = fixture(common).core;
  const b = fixture({ ...common, issuer: 'https://auth.example/another' }).core;
  try {
    await codeRequest(a);
    await codeRequest(b);
    for (const core of [a, b]) {
      const result = await core.authorize({ identity, query: browserQuery() });
      assert.ok('status' in result && result.status === 302);
      const callback = new URL(result.headers.Location!);
      assert.ok(callback.searchParams.has('code'));
      assert.deepEqual(callback.searchParams.getAll('iss'), [core.issuer]);
    }
  } finally { await a.close(); await b.close(); }
});
