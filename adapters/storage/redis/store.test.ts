import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import test from 'node:test';
import { createClient } from '@redis/client';
import { testStorageAdapter } from '../../../testing/index.ts';
import { records } from '../../../testing/storage/records.ts';
import { prepareCode } from '../../../testing/storage/authorization.ts';
import { capabilities, independentStores } from '../shared/test-fixtures.ts';
import { createRedisStore } from './store.ts';

const url = process.env.OAUTH_TEST_REDIS_URL;
const integration = url ? test : test.skip;

test('Redis rejects invalid namespaces and missing client methods', () => {
  assert.throws(() => createRedisStore({ client: {} as never }), /client/);
  assert.throws(() => createRedisStore({ client: createClient(), prefix: 'unsafe:*' }), /prefix/);
});

test('Redis never retries a write with an unknown outcome', async () => {
  let writes = 0;
  const store = createRedisStore({ client: {
    async sendCommand(command) {
      if (command[2] === '0') return 1;
      writes++;
      throw new Error('connection lost');
    },
  } });
  await assert.rejects(store.saveAccessToken(records().access), /connection lost/);
  assert.equal(writes, 1);
  await store.close();
});

integration('Redis contract, consent, revocation and TTL on independent connections', async () => {
  assert.ok(url);
  const options = url.startsWith('/') ? { socket: { path: url, reconnectStrategy: false as const } }
    : { url, socket: { reconnectStrategy: false as const } };
  const client = createClient(options);
  const other = createClient(options);
  const prefix = 'test-' + randomUUID();
  const first = createRedisStore({ client, prefix });
  const second = createRedisStore({ client: other, prefix });
  try {
    await client.connect();
    await other.connect();
    await independentStores(first, second);
    await testStorageAdapter({ capabilities, createStore() { return createRedisStore({ client, prefix }); } });
    const data = records();
    await second.saveAccessToken(data.access);
    const ttl = await other.pTTL(prefix + ':access:' + data.access.tokenHash);
    assert.ok(ttl > 0 && ttl <= data.access.expiresAt - data.now);
    const { code, access, refresh, now } = await prepareCode(second);
    assert.equal(await second.redeemAuthorizationCode({ codeHash: code.codeHash, version: code.version,
      accessToken: access, refreshToken: refresh, now }), 'issued');
    const retention = await other.pTTL(prefix + ':code:' + code.codeHash);
    assert.ok(retention > refresh.familyExpiresAt - now, 'Spent code must survive the refresh family');
    const isolated = createRedisStore({ client, prefix: prefix + '-other' });
    assert.equal(await isolated.findAccessToken(data.access.tokenHash), null);
    await isolated.close();
  } finally {
    await Promise.all([first.close(), second.close()]);
    if (client.isOpen) await client.close();
    if (other.isOpen) await other.close();
  }
});
