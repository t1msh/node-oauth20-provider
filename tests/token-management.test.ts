import assert from 'node:assert/strict';
import test from 'node:test';
import { mkdtemp, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { createHash } from 'node:crypto';
import { createMemoryStore } from '../adapters/storage/memory/store.ts';
import { createSqliteStore } from '../adapters/storage/sqlite/store.ts';
import { basic, codeRequest, fixture, issuer, pair, post, resource, rotate } from './fixtures/management.ts';
import type { AuthorizationServer, TokenRequest } from '../src/index.ts';

function barrier() {
  let resolve!: () => void;
  const promise = new Promise<void>(function wait(done) { resolve = done; });
  return { promise, resolve };
}

async function serviceToken(core: AuthorizationServer, tenantId?: string): Promise<string> {
  const request = post({ grant_type: 'client_credentials' }, 'owner');
  const result = await core.token({ ...request, ...(tenantId ? { context: { tenantId } } : {}) });
  assert.equal(result.status, 200);
  assert.ok(typeof result.body.access_token === 'string');
  return result.body.access_token;
}

test('introspection authenticates an explicitly permitted confidential client before lookup', async () => {
  const memory = createMemoryStore();
  const ids = ['api'];
  let lookups = 0;
  const { core } = fixture({ introspection: { clientIds: ids }, store: {
    ...memory, async findAccessToken(hash, operation) {
      lookups++;
      assert.ok(operation);
      return memory.findAccessToken(hash, operation);
    },
  } });
  try {
    ids.push('other');
    const token = await serviceToken(core);
    const invalid = post({ token });
    for (const request of [invalid, post({ token }, 'other'), post({ token }, 'owner'),
      post({ token, client_id: 'browser' }), post({ token, client_id: 'api', client_secret: 'wrong' }),
      { ...invalid, headers: { ...invalid.headers, authorization: basic('api', 'wrong') } }]) {
      const result = await core.introspect(request);
      assert.equal(result.status, 401);
      assert.equal(result.body.error, 'invalid_client');
      assert.match(result.headers['WWW-Authenticate']!, /^Basic /);
    }
    assert.equal(lookups, 0);
    const active = await core.introspect(post({ token, client_id: 'api', client_secret: 'demo-secret' }));
    assert.equal(active.status, 200);
    assert.deepEqual(active.body, { active: true, client_id: 'owner', token_type: 'Bearer', scope: 'read',
      iss: issuer, aud: resource, iat: 1_800_000_000, exp: 1_800_003_600 });
    assert.equal(active.headers['Cache-Control'], 'no-store');
    assert.equal(lookups, 1);
  } finally { await core.close(); }
});

test('both endpoints reject ambiguous or malformed requests and sanitize storage failures', async () => {
  const { core } = fixture({ store: { ...createMemoryStore(), async findAccessToken() {
    throw new Error('private storage detail');
  } } });
  try {
    for (const endpoint of [core.introspect, core.revoke]) {
      const good = post({ token: 'secret' }, 'api');
      const malformed: TokenRequest[] = [
        { ...good, method: 'GET' }, { ...good, body: '' }, { ...good, body: 'token=' },
        { ...good, body: 'token=%ZZ' }, { ...good, body: 'token=a&token=b' },
        { ...good, body: 'token=a&token_type_hint=a&token_type_hint=b' },
        { ...good, body: 'token=a&client_id=api&client_secret=demo-secret' },
        { ...good, headers: { ...good.headers, 'content-type': 'application/json' } },
        { ...good, headers: { ...good.headers, Authorization: basic('api') } },
        { ...good, body: 'token=' + 'x'.repeat(16_384) },
      ];
      for (const request of malformed) {
        const response = await endpoint(request);
        assert.equal(response.status, 400);
        assert.equal(response.body.error, 'invalid_request');
      }
      const failure = await endpoint(good);
      assert.equal(failure.status, 500);
      assert.equal(failure.body.error, 'server_error');
      assert.equal(JSON.stringify(failure).includes('private storage detail'), false);
    }
  } finally { await core.close(); }
});

test('tenant, resource, expiry and client ownership constrain management requests', async () => {
  const store = createMemoryStore();
  const { core, advance } = fixture({ store, accessTokenTtl: 3 });
  const other = fixture({ store, resource: 'urn:other' }).core;
  try {
    const token = await serviceToken(core, 'one');
    const context = { tenantId: 'one' };
    const inspect = { ...post({ token }, 'api'), context };
    const revoke = { ...post({ token }, 'owner'), context };
    assert.deepEqual((await core.introspect({ ...inspect, context: { tenantId: 'two' } })).body, { active: false });
    assert.deepEqual((await other.introspect(inspect)).body, { active: false });
    await other.revoke(revoke);
    await core.revoke({ ...revoke, context: { tenantId: 'two' } });
    await core.revoke({ ...post({ token }, 'other'), context });
    const forgery = await core.revoke({ ...post({ token, client_id: 'owner' }), context });
    assert.equal(forgery.status, 401);
    assert.equal((await core.introspect(inspect)).body.active, true);
    advance(3000);
    assert.deepEqual((await core.introspect(inspect)).body, { active: false });
    assert.equal((await core.revoke(revoke)).status, 200);
  } finally { await core.close(); await other.close(); }
});

test('revocation is idempotent and audit never includes credentials or introspection data', async () => {
  const { core, events } = fixture();
  try {
    const token = await serviceToken(core);
    const unknown = await core.revoke(post({ token: 'unknown' }, 'owner'));
    const request = { ...post({ token, token_type_hint: 'refresh_token' }, 'owner'), context: { requestId: 'req-1' } };
    const revoked = await core.revoke(request);
    assert.equal(revoked.status, 200);
    assert.deepEqual(revoked, unknown);
    assert.deepEqual(await core.revoke(request), unknown);
    assert.deepEqual((await core.introspect(post({ token }, 'api'))).body, { active: false });
    await assert.rejects(core.authenticate({ headers: { authorization: 'Bearer ' + token } }));
    const grants = events.filter(event => event.name === 'grant_revoked');
    assert.equal(grants.length, 1);
    assert.equal(grants[0]?.operation, 'revoke');
    assert.equal(grants[0]?.requestId, 'req-1');
    assert.equal(grants[0]?.reason, 'client_revocation');
    const log = JSON.stringify(events);
    for (const value of [token, basic('owner'), 'demo-secret', createHash('sha256').update(token).digest('hex')]) {
      assert.equal(log.includes(value), false);
    }
  } finally { await core.close(); }
});

test('a failed revocation never reports success and can be retried', async () => {
  const memory = createMemoryStore();
  let unavailable = true;
  const { core, events } = fixture({ store: { ...memory,
    async revokeGrant(key, operation) {
      if (unavailable) throw new Error('private database detail');
      await memory.revokeGrant(key, operation);
    },
  } });
  try {
    const token = await serviceToken(core);
    const request = post({ token }, 'owner');
    const failed = await core.revoke(request);
    assert.equal(failed.status, 500);
    assert.equal(failed.body.error, 'server_error');
    assert.equal(events.some(event => event.name === 'grant_revoked'), false);
    assert.ok(events.some(event => event.name === 'storage_failed' && event.operation === 'revoke'));
    assert.equal((await core.introspect(post({ token }, 'api'))).body.active, true);
    unavailable = false;
    assert.equal((await core.revoke(request)).status, 200);
    assert.deepEqual((await core.introspect(post({ token }, 'api'))).body, { active: false });
  } finally { await core.close(); }
});

for (const backend of ['memory', 'sqlite']) {
  test(backend + ' reports refresh state without consuming it and revokes only the linked family', async () => {
    const store = backend === 'memory' ? createMemoryStore() :
      createSqliteStore({ filename: ':memory:', clock: () => 1_800_000_000_000 });
    const { core, advance } = fixture({ store, refresh: { tokenTtl: 30, familyTtl: 60 } });
    try {
      const first = pair(await core.token(await codeRequest(core)));
      const unrelated = pair(await core.token(await codeRequest(core)));
      const inspector = post({ token: first.refresh, token_type_hint: 'access_token' }, 'api');
      const active = await core.introspect(inspector);
      assert.deepEqual(active.body, { active: true, client_id: 'browser', scope: 'read write', sub: 'alice', token_type: 'refresh_token',
        iss: issuer, aud: resource, iat: 1_800_000_000, exp: 1_800_000_030 });
      const next = pair(await core.token(rotate(first.refresh)));
      assert.deepEqual((await core.introspect(inspector)).body, { active: false });
      await core.revoke(post({ token: first.refresh, client_id: 'browser' }));
      assert.equal((await core.introspect(post({ token: next.refresh }, 'api'))).body.active, true);
      const result = await core.revoke(post({ token: next.refresh, token_type_hint: 'unknown', client_id: 'browser' }));
      assert.equal(result.status, 200);
      for (const token of [first.access, next.access, next.refresh]) {
        assert.deepEqual((await core.introspect(post({ token }, 'api'))).body, { active: false });
      }
      assert.equal((await core.token(rotate(next.refresh))).body.error, 'invalid_grant');
      assert.equal((await core.introspect(post({ token: unrelated.access }, 'api'))).body.active, true);
      advance(30_000);
      assert.deepEqual((await core.introspect(post({ token: unrelated.refresh }, 'api'))).body, { active: false });
      assert.equal((await core.introspect(post({ token: unrelated.access }, 'api'))).body.active, true);
    } finally { await core.close(); }
  });
}

test('revocation waits for the outcome of an in-flight write even when the caller disconnects', async () => {
  const memory = createMemoryStore();
  const entered = barrier();
  const release = barrier();
  let finished = false;
  const controller = new AbortController();
  const { core, events } = fixture({ store: { ...memory, async revokeGrant(key, operation) {
    assert.ok(operation);
    entered.resolve();
    await release.promise;
    assert.ok(operation.signal.aborted);
    await memory.revokeGrant(key);
  } } });
  try {
    const token = await serviceToken(core);
    const request = { ...post({ token }, 'owner'), signal: controller.signal };
    const result = core.revoke(request).finally(() => { finished = true; });
    await entered.promise;
    controller.abort('private reason');
    await new Promise(resolve => setImmediate(resolve));
    assert.equal(finished, false);
    assert.equal(events.some(event => event.name === 'grant_revoked'), false);
    release.resolve();
    assert.equal((await result).status, 200);
    assert.deepEqual((await core.introspect(post({ token }, 'api'))).body, { active: false });
    assert.equal(JSON.stringify(events).includes('private reason'), false);
  } finally { release.resolve(); await core.close(); }
});

test('an aborted token lookup cannot resume a revocation or disclose an introspection result', async () => {
  for (const endpoint of ['revoke', 'introspect'] as const) {
    const memory = createMemoryStore();
    const entered = barrier();
    const release = barrier();
    const controller = new AbortController();
    let writes = 0;
    const { core, events } = fixture({ store: { ...memory,
      async findAccessToken(hash, operation) {
        assert.ok(operation);
        entered.resolve();
        await release.promise;
        return memory.findAccessToken(hash);
      },
      async revokeGrant() { writes++; },
    } });
    try {
      const token = await serviceToken(core);
      const request = post({ token }, endpoint === 'revoke' ? 'owner' : 'api');
      const pending = core[endpoint]({ ...request, signal: controller.signal });
      await entered.promise;
      controller.abort();
      const result = await pending;
      assert.equal(result.status, 500);
      assert.equal(result.body.active, undefined);
      release.resolve();
      await new Promise(resolve => setImmediate(resolve));
      assert.equal(writes, 0);
      assert.ok(events.some(event => event.name === 'operation_cancelled' && event.operation === endpoint));
    } finally { release.resolve(); await core.close(); }
  }
});

test('SQLite persists client revocation across connections and after reopening', async () => {
  const folder = await mkdtemp(join(tmpdir(), 'oauth-revoke-'));
  const filename = join(folder, 'db.sqlite');
  function open() {
    return fixture({ store: createSqliteStore({ filename, clock: () => 1_800_000_000_000 }) }).core;
  }
  const first = open();
  const second = open();
  try {
    const issued = pair(await first.token(await codeRequest(first)));
    const input = post({ token: issued.refresh }, 'api');
    assert.equal((await second.introspect(input)).body.active, true);
    await first.revoke(post({ token: issued.access, client_id: 'browser' }));
    assert.deepEqual((await second.introspect(input)).body, { active: false });
    await first.close();
    const reopened = open();
    try {
      assert.equal((await reopened.token(rotate(issued.refresh))).body.error, 'invalid_grant');
      assert.deepEqual((await reopened.introspect(input)).body, { active: false });
    } finally { await reopened.close(); }
  } finally {
    await first.close();
    await second.close();
    await rm(folder, { recursive: true, force: true });
  }
});
