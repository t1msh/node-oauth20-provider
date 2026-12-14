import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { createAuthorizationServer } from '../src/index.ts';
import type { Client, ManagedRefreshTokenStore } from '../src/index.ts';
import { createMemoryStore } from '../adapters/storage/memory/store.ts';
import { createSqliteStore } from '../adapters/storage/sqlite/store.ts';
import { clients, exchange, second, signed, signer } from './fixtures/extensions.ts';
import { issuer, pair, post, resource, rotate } from './fixtures/management.ts';

const both = '&resource=' + resource + '&resource=' + second;
const inspectors = ['primary', 'secondary', 'default-only', 'neither', 'api'];
const targets: Record<string, string[]> = { primary: [resource], secondary: [second], neither: [], api: [resource, second] };

async function findClient(id: string): Promise<Client | null> {
  if (!inspectors.includes(id)) return clients(id);
  const resources = targets[id];
  return { id, type: 'confidential', grantTypes: [], scopes: [], authenticationMethods: ['client_secret_basic'],
    ...(resources ? { resources } : {}) };
}

function options(store: ManagedRefreshTokenStore) {
  return {
    issuer, resource, resources: [second], store, authorization: {}, refresh: {}, revocation: true,
    introspection: { clientIds: inspectors }, clients: { findClient },
    async authenticateClient(_client: Client, secret: string) { return secret === 'demo-secret'; },
  };
}

function inspect(token: string, id = 'api') { return post({ token }, id); }
function revoke(token: string) { return post({ token, client_id: 'browser', token_type_hint: 'access_token' }); }

for (const backend of ['memory', 'sqlite']) {
  test(backend + ' introspection discloses only audiences granted to the calling API', async () => {
    const store = backend === 'memory' ? createMemoryStore() : createSqliteStore({ filename: ':memory:' });
    const core = createAuthorizationServer(options(store));
    try {
      const { request } = await exchange(core, both);
      const issued = pair(await core.token({ ...request, body: request.body + '&resource=' + second }));
      for (const id of ['primary', 'default-only', 'neither']) {
        assert.deepEqual((await core.introspect(inspect(issued.access, id))).body, { active: false });
      }
      assert.equal((await core.introspect(inspect(issued.access, 'secondary'))).body.active, true);
      for (const id of ['primary', 'secondary', 'default-only', 'neither']) {
        assert.deepEqual((await core.introspect(inspect(issued.refresh, id))).body, { active: false });
      }
      assert.deepEqual((await core.introspect(inspect(issued.refresh))).body.aud, [resource, second]);
      const next = pair(await core.token(rotate(issued.refresh)));
      assert.equal((await core.introspect(inspect(next.access, 'default-only'))).body.active, true);
      assert.deepEqual((await core.introspect(inspect(next.access, 'secondary'))).body, { active: false });
    } finally { await core.close(); }
  });
}

test('SQLite revocation survives resource removal and restoration, even if the primary target changed', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'oauth-resources-'));
  const filename = join(directory, 'oauth.sqlite');
  function open(resources: string[]) {
    return createAuthorizationServer({ ...options(createSqliteStore({ filename })), resources });
  }
  let core = open([second]);
  try {
    const grants = [];
    for (const query of [both, '&resource=' + second + '&resource=' + resource]) {
      const { request } = await exchange(core, query);
      grants.push(pair(await core.token({ ...request, body: request.body + '&resource=' + resource })));
    }
    await core.close();
    core = open([]);
    for (const grant of grants) {
      assert.deepEqual((await core.introspect(inspect(grant.refresh))).body, { active: false });
      assert.equal((await core.introspect(inspect(grant.access))).body.active, true);
      assert.equal((await core.revoke(post({ token: grant.refresh, client_id: 'other' }))).status, 200);
      assert.equal((await core.introspect(inspect(grant.access))).body.active, true);
      assert.equal((await core.revoke(revoke(grant.refresh))).status, 200);
      assert.deepEqual((await core.introspect(inspect(grant.access))).body, { active: false });
      await assert.rejects(core.authenticate({ headers: { authorization: 'Bearer ' + grant.access } }));
    }
    await core.close();
    core = open([second]);
    for (const grant of grants) assert.equal((await core.token(rotate(grant.refresh))).body.error, 'invalid_grant');
  } finally { await core.close(); await rm(directory, { recursive: true, force: true }); }
});

test('only the original issuer, tenant and client can revoke a partially retired refresh grant', async () => {
  const store = createMemoryStore();
  const base = options(store);
  const original = createAuthorizationServer(base);
  const otherIssuer = createAuthorizationServer({ ...base, issuer: 'https://other.example/', resources: [] });
  const unrelated = createAuthorizationServer({ ...base, resource: 'urn:other', resources: [] });
  const reduced = createAuthorizationServer({ ...base, resources: [], clients: {
    async findClient(id, context) {
      const client = await findClient(id);
      if (!client) return null;
      return { ...client, resources: [], ...(context.tenantId && { tenantId: context.tenantId }) };
    },
  } });
  try {
    const { request } = await exchange(original, both);
    const grant = pair(await original.token(request));
    const input = revoke(grant.refresh);
    for (const core of [otherIssuer, unrelated]) {
      assert.equal((await core.revoke(input)).status, 200);
      assert.equal((await original.introspect(inspect(grant.refresh))).body.active, true);
    }
    assert.equal((await reduced.revoke({ ...input, context: { tenantId: 'other' } })).status, 200);
    assert.equal((await original.introspect(inspect(grant.refresh))).body.active, true);
    assert.equal((await reduced.revoke(input)).status, 200);
    assert.deepEqual((await original.introspect(inspect(grant.refresh))).body, { active: false });
    assert.deepEqual((await original.introspect(inspect(grant.access))).body, { active: false });
  } finally { await Promise.all([original.close(), otherIssuer.close(), unrelated.close(), reduced.close()]); }
});

test('DPoP policy changes affect access checks and introspection without preventing owner revocation', async () => {
  const store = createMemoryStore();
  const base = options(store);
  const bearer = createAuthorizationServer(base);
  const strict = createAuthorizationServer({ ...base, store, dpop: { required: true } });
  const optional = createAuthorizationServer({ ...base, store, dpop: {} });
  try {
    const service = post({ grant_type: 'client_credentials' }, 'owner');
    const plain = String((await bearer.token(service)).body.access_token);
    const key = signer();
    const bound = String((await strict.token(signed(service, key.proof()))).body.access_token);
    assert.equal((await optional.introspect(inspect(plain))).body.active, true);
    assert.equal((await optional.introspect(inspect(bound))).body.active, true);
    assert.deepEqual((await strict.introspect(inspect(bound))).body.cnf, { jkt: key.jkt });
    await assert.rejects(strict.authenticate({ headers: { authorization: 'Bearer ' + plain } }));
    assert.deepEqual((await strict.introspect(inspect(plain))).body, { active: false });
    assert.deepEqual((await bearer.introspect(inspect(bound))).body, { active: false });
    for (const [core, token] of [[strict, plain], [bearer, bound]] as const) {
      assert.equal((await core.revoke(post({ token }, 'owner'))).status, 200);
      assert.deepEqual((await optional.introspect(inspect(token))).body, { active: false });
    }
  } finally { await Promise.all([strict.close(), optional.close(), bearer.close()]); }
});

test('strict DPoP permits a refresh upgrade and disabling DPoP hides the bound successor', async () => {
  const store = createMemoryStore();
  const base = options(store);
  const bearer = createAuthorizationServer(base);
  const strict = createAuthorizationServer({ ...base, store, dpop: { required: true } });
  try {
    const { request } = await exchange(bearer, '');
    const first = pair(await bearer.token(request));
    assert.equal((await strict.introspect(inspect(first.refresh))).body.active, true);
    const key = signer();
    const next = pair(await strict.token(signed(rotate(first.refresh), key.proof())));
    assert.deepEqual((await strict.introspect(inspect(next.refresh))).body.cnf, { jkt: key.jkt });
    assert.deepEqual((await bearer.introspect(inspect(next.refresh))).body, { active: false });
    assert.equal((await bearer.revoke(revoke(next.refresh))).status, 200);
    assert.deepEqual((await strict.introspect(inspect(next.access))).body, { active: false });
  } finally { await Promise.all([strict.close(), bearer.close()]); }
});
