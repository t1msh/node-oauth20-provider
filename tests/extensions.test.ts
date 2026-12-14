import assert from 'node:assert/strict';
import test from 'node:test';
import { createMemoryStore } from '../adapters/storage/memory/store.ts';
import { createSqliteStore } from '../adapters/storage/sqlite/store.ts';
import { createFetchAdapter } from '../adapters/http/fetch/index.ts';
import { createAuthorizationServer } from '../src/index.ts';
import { basic, browserQuery, identity, issuer, post, resource, rotate } from './fixtures/management.ts';
import {
  apiUrl, clients, decision, deviceGrant, exchange, extended, second, sha, sharedExtensions,
  signed, signer, start, tokenUrl, verificationUri,
} from './fixtures/extensions.ts';

const standard = { issuer, resource, clients: { async findClient(id: string) { return clients(id); } },
  async authenticateClient() { return false; } };
const service = post({ grant_type: 'client_credentials' }, 'owner');

for (const name of ['memory', 'sqlite']) {
  test(name + ' atomically approves and consumes a device grant, binds refresh and checks proof replay', async () => {
    const store = name === 'memory' ? createMemoryStore() : createSqliteStore({ filename: ':memory:' });
    const core = extended(store);
    try { await sharedExtensions(core, core); }
    finally { await core.close(); }
  });
}

test('disabled extensions are not advertised or reachable and missing capabilities fail at construction', async () => {
  const store = createMemoryStore();
  const core = createAuthorizationServer({ ...standard, store });
  try {
    assert.equal(core.metadata().body.device_authorization_endpoint, undefined);
    assert.equal(core.metadata().body.dpop_signing_alg_values_supported, undefined);
    assert.equal((await core.deviceAuthorization(post({}))).status, 404);
    assert.equal((await core.token(post({ grant_type: deviceGrant }))).body.error, 'unsupported_grant_type');
    const custom = { findAccessToken: store.findAccessToken, saveAccessToken: store.saveAccessToken };
    assert.throws(() => createAuthorizationServer({ ...standard, store: custom as typeof store, device: { verificationUri } }), /DeviceStore/);
    assert.throws(() => createAuthorizationServer({ ...standard, store: custom as typeof store, dpop: {} }), /DPoPReplayStore/);
    assert.throws(() => createAuthorizationServer({ ...standard, store, resources: ['https://api.example/#foo'] }));
    assert.throws(() => createAuthorizationServer({ ...standard, store, device: { verificationUri: 'http://example.org' } }));
    assert.throws(() => createAuthorizationServer({ ...standard, store, endpointPaths: { deviceAuthorization: '/org/token' },
      device: { verificationUri } }), /distinct/);
  } finally { await core.close(); }
});

test('device polling persists backoff, session and tenant checks, denial, client isolation and expiry', async () => {
  let now = Date.now();
  const core = extended(createMemoryStore(), () => now);
  try {
    const { userCode, poll } = await start(core);
    assert.equal((await core.token({ ...poll, context: { tenantId: 'other' } })).body.error, 'invalid_grant');
    assert.equal((await core.token({ ...poll, body: poll.body.replace('browser', 'other') })).body.error, 'invalid_grant');
    assert.equal((await core.token(poll)).body.error, 'authorization_pending');
    now += 1000;
    assert.equal((await core.token(poll)).body.error, 'slow_down');
    const confirm = await decision(core, userCode);
    assert.equal((await core.decideDevice({ ...confirm, identity: { ...identity, sessionId: 'different' } })).status, 400);
    assert.equal((await core.decideDevice({ ...confirm, context: { tenantId: 'other' } })).status, 400);
    assert.equal((await core.decideDevice(confirm)).status, 200);
    now += 5000;
    assert.equal((await core.token(poll)).body.error, 'slow_down');
    now += 15_000;
    assert.equal((await core.token(poll)).status, 200);
    assert.equal((await core.token(poll)).body.error, 'invalid_grant');
    const denied = await start(core);
    assert.equal((await core.decideDevice({ ...await decision(core, denied.userCode), decision: 'deny' })).status, 200);
    assert.equal((await core.token(denied.poll)).body.error, 'access_denied');
    const expired = await start(core);
    now += 600_000;
    assert.equal((await core.token(expired.poll)).body.error, 'expired_token');
    assert.equal((await core.verifyDevice({ userCode: expired.userCode, identity })).status, 400);
  } finally { await core.close(); }
});

test('a device-only server can rotate, narrow permissions and advertise its endpoints without browser code flow', async () => {
  const core = createAuthorizationServer({ ...standard, store: createMemoryStore(), refresh: {}, resources: [second],
    device: { verificationUri }, policy: { async authorizeDevice(input) {
      assert.equal(input.subjectId, identity.subjectId);
      assert.ok(input.operation);
      return { scopes: [] };
    } } });
  try {
    assert.deepEqual(core.metadata().body.grant_types_supported, ['client_credentials', deviceGrant, 'refresh_token']);
    assert.equal(core.metadata().body.device_authorization_endpoint, issuer + 'device_authorization');
    assert.equal(core.endpoints.authorization, undefined);
    const { poll, userCode } = await start(core);
    assert.equal((await core.decideDevice(await decision(core, userCode))).status, 200);
    const result = await core.token(poll);
    assert.equal(result.body.scope, '');
    assert.ok(typeof result.body.refresh_token === 'string');
    assert.equal((await core.token(rotate(result.body.refresh_token))).status, 200);
  } finally { await core.close(); }
});

test('resource limits apply to client credentials, authorization, refresh and audience lookup', async () => {
  const core = extended(createMemoryStore());
  try {
    const issued = await core.token(post({ grant_type: 'client_credentials', resource: second }, 'owner'));
    const headers = { authorization: 'Bearer ' + issued.body.access_token };
    assert.equal((await core.authenticate({ headers, resource: second })).resource, second);
    await assert.rejects(core.authenticate({ headers }));
    assert.equal((await core.token(post({ grant_type: 'client_credentials', resource: 'urn:unknown' }, 'owner'))).body.error, 'invalid_target');
    const unregistered = await core.deviceAuthorization(post({ client_id: 'other', resource: second }));
    assert.equal(unregistered.body.error, 'invalid_target');
    const invalid = await core.authorize({ identity, query: browserQuery() + '&resource=' + resource + '&resource=urn:bad' });
    assert.ok('status' in invalid && new URL(invalid.headers.Location!).searchParams.get('error') === 'invalid_target');
    const { request } = await exchange(core, '&resource=' + second);
    assert.equal((await core.token({ ...request, body: request.body + '&resource=' + resource })).body.error, 'invalid_target');
    const pair = await core.token(request);
    const refresh = rotate(String(pair.body.refresh_token));
    assert.equal((await core.token({ ...refresh, body: refresh.body + '&resource=' + resource })).body.error, 'invalid_target');
    assert.equal((await core.token(refresh)).status, 200);
  } finally { await core.close(); }
});

test('DPoP validates public ES256 signatures, target, time, method, jti and duplicate headers', async () => {
  const core = extended(createMemoryStore(), Date.now, true);
  const key = signer();
  try {
    assert.deepEqual(core.metadata().body.dpop_signing_alg_values_supported, ['ES256']);
    assert.equal((await core.token(service)).body.error, 'invalid_dpop_proof');
    const valid = key.proof();
    const forged = valid.slice(0, -6) + 'AAAAAA';
    for (const proof of [forged, 'bad', key.proof({ htm: 'GET' }), key.proof({ htu: tokenUrl + '?foo' }),
      key.proof({ htu: 'https://other.example/token' }), key.proof({ jti: '' }), key.proof({ iat: 0 }),
      key.proof({ iat: Math.floor(Date.now() / 1000) + 3600 }), key.proof({}, { alg: 'none' }),
      key.proof({}, { typ: 'JWT' }), key.proof({}, { jwk: { ...key.jwk, d: 'private' } })]) {
      assert.equal((await core.token(signed(service, proof))).body.error, 'invalid_dpop_proof');
    }
    const duplicate = await core.token({ ...service, headers: { ...service.headers, DPoP: [valid, valid] } });
    assert.equal(duplicate.body.error, 'invalid_dpop_proof');
    const accepted = await core.token(signed(service, valid));
    assert.equal(accepted.body.token_type, 'DPoP');
    assert.equal((await core.token(signed(service, valid))).body.error, 'invalid_dpop_proof');
    const token = String(accepted.body.access_token);
    const inspected = await core.introspect(post({ token }, 'api'));
    assert.equal(inspected.body.token_type, 'DPoP');
    assert.deepEqual(inspected.body.cnf, { jkt: key.jkt });
    await assert.rejects(core.authenticate({ headers: { authorization: 'Bearer ' + token } }));
  } finally { await core.close(); }
});

test('DPoP authorization code and refresh binding survive invalid proofs and reject bearer downgrade', async () => {
  const core = extended(createMemoryStore());
  const key = signer();
  try {
    const { request } = await exchange(core, '&dpop_jkt=' + key.jkt);
    assert.equal((await core.token(request)).body.error, 'invalid_grant');
    assert.equal((await core.token(signed(request, signer().proof()))).body.error, 'invalid_grant');
    const issued = await core.token(signed(request, key.proof()));
    assert.equal(issued.body.token_type, 'DPoP');
    const token = String(issued.body.access_token);
    await assert.rejects(core.authenticate({ headers: { authorization: 'Bearer ' + token } }));
    const oauth = createFetchAdapter(core);
    const settings = { publicOrigin: 'https://api.example' };
    const claims = { htm: 'GET', htu: apiUrl, ath: sha(token) };
    function access(proof: string) {
      return new Request(apiUrl + '?q=1', { headers: { authorization: 'DPoP ' + token, DPoP: proof } });
    }
    for (const proof of [key.proof({ ...claims, ath: sha('wrong') }), signer().proof(claims), key.proof({ ...claims, htm: 'POST' })]) {
      const denied = await oauth.authenticate(access(proof), settings);
      assert.ok(denied instanceof Response && denied.status === 401);
      assert.match(denied.headers.get('www-authenticate')!, /^DPoP/);
    }
    const valid = await oauth.authenticate(access(key.proof(claims)), settings);
    assert.ok(!(valid instanceof Response) && valid.dpopJkt === key.jkt);
    const refresh = rotate(String(issued.body.refresh_token));
    assert.equal((await core.token(refresh)).body.error, 'invalid_grant');
    assert.equal((await core.token(signed(refresh, key.proof()))).body.token_type, 'DPoP');
  } finally { await core.close(); }
});

test('Fetch exposes device authorization and forwards token endpoint proofs', async () => {
  const core = extended(createMemoryStore());
  const oauth = createFetchAdapter(core);
  try {
    const result = await oauth.fetch(new Request(issuer + 'device_authorization', { method: 'POST',
      body: new URLSearchParams({ client_id: 'browser' }) }));
    assert.equal(result.status, 200);
    assert.ok((await result.json() as { user_code: string }).user_code);
    const issued = await oauth.fetch(new Request(tokenUrl, { method: 'POST', headers: {
      authorization: basic('owner'), DPoP: signer().proof() }, body: new URLSearchParams({ grant_type: 'client_credentials' }) }));
    assert.equal((await issued.json() as { token_type: string }).token_type, 'DPoP');
  } finally { await core.close(); }
});

test('a failed device update leaves approval available and hides storage error details', async () => {
  const memory = createMemoryStore();
  let fail = true;
  const core = extended({
    ...memory,
    async updateDevice(input, operation) {
      assert.ok(operation);
      if (input.accessToken && fail) throw new Error('private database error');
      return memory.updateDevice(input, operation);
    },
  });
  try {
    const { userCode, poll } = await start(core);
    const confirmed = await core.decideDevice(await decision(core, userCode));
    assert.equal(confirmed.status, 200);
    const error = await core.token(poll);
    assert.equal(error.status, 500);
    assert.doesNotMatch(JSON.stringify(error), /private database error/);
    fail = false;
    assert.equal((await core.token(poll)).status, 200);
  } finally { await core.close(); }
});

test('the replay store fails closed and an unconfirmed proof write cannot issue a token', async () => {
  const memory = createMemoryStore();
  let issued = 0;
  const core = extended({
    ...memory,
    async claimDPoPProof(_digest, _expiry, _now, operation) {
      assert.ok(operation);
      throw new Error('private failure');
    },
    async saveAccessToken() { issued++; },
  });
  try {
    const result = await core.token(signed(service, signer().proof()));
    assert.equal(result.body.error, 'server_error');
    assert.equal(issued, 0);
    assert.doesNotMatch(JSON.stringify(result), /private failure/);
  } finally { await core.close(); }
});

test('multi-resource consent is explicit, never inherited from a single API and remains stable through rotation', async () => {
  const store = createSqliteStore({ filename: ':memory:' });
  const core = createAuthorizationServer({ ...standard, store, resources: [second], authorization: { consentStore: store },
    refresh: {}, introspection: { clientIds: ['api'] }, async authenticateClient(_client, candidate) { return candidate === 'demo-secret'; } });
  try {
    await exchange(core, '');
    const query = '&resource=' + resource + '&resource=' + second;
    const { request } = await exchange(core, query);
    const issued = await core.token({ ...request, body: request.body + '&resource=' + second });
    const inspected = await core.introspect(post({ token: String(issued.body.refresh_token) }, 'api'));
    assert.deepEqual(inspected.body.aud, [resource, second]);
    const wrong = await core.token({ ...request, body: request.body + '&resource=urn:invalid' });
    assert.equal(wrong.body.error, 'invalid_target');
    const refresh = rotate(String(issued.body.refresh_token));
    const next = await core.token({ ...refresh, body: refresh.body + '&resource=' + resource });
    assert.equal(next.status, 200);
    const active = await core.introspect(post({ token: String(next.body.refresh_token) }, 'api'));
    assert.deepEqual(active.body.aud, [resource, second]);
    await exchange(core, query);
  } finally { await core.close(); }
});
