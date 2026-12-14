import assert from 'node:assert/strict';
import test from 'node:test';
import { Pool } from 'pg';
import { setTimeout as delay } from 'node:timers/promises';
import { createOperation } from '../../../src/core/operation.ts';
import { testStorageAdapter } from '../../../testing/index.ts';
import { records } from '../../../testing/storage/records.ts';
import { capabilities, independentStores } from '../shared/test-fixtures.ts';
import { createPostgresStore } from './store.ts';
import { SQL } from './queries.ts';

const url = process.env.OAUTH_TEST_POSTGRES_URL;
const integration = url ? test : test.skip;

test('PostgreSQL requires an application pool', () => {
  assert.throws(() => createPostgresStore({ pool: {} as Pool }), /pool/);
});

test('PostgreSQL shares failed initialization, releases the client and allows a retry', async () => {
  let attempts = 0;
  let releases = 0;
  const store = createPostgresStore({ pool: {
    async connect() {
      attempts++;
      return {
        async query(text) {
          if (text === SQL.schemaLock && attempts === 1) throw new Error('schema failure');
          return { rows: [] };
        },
        release() { releases++; },
      };
    },
  } });
  const results = await Promise.allSettled([store.init(), store.init()]);
  assert.deepEqual(results.map(result => result.status), ['rejected', 'rejected']);
  assert.equal(attempts, 1);
  assert.equal(releases, 1);
  await store.init();
  assert.equal(attempts, 2);
  assert.equal(releases, 2);
  await store.close();
});

integration('PostgreSQL rolls back when lock wait exceeds expiry or cancellation', async () => {
  assert.ok(url);
  const pool = new Pool({ connectionString: url, max: 3, connectionTimeoutMillis: 3000 });
  const store = createPostgresStore({ pool });
  const blocker = await pool.connect();
  const scope = createOperation(3000);
  try {
    await store.init();
    const first = records().access;
    const second = records().access;
    await blocker.query('BEGIN');
    await blocker.query(SQL.lock, [['access:' + first.tokenHash, 'access:' + second.tokenHash]]);
    const short = { ...first, expiresAt: Date.now() + 100 };
    const expired = assert.rejects(store.saveAccessToken(short), /outside its lifetime|Expired/);
    const cancelled = assert.rejects(store.saveAccessToken(second, scope.context));
    await delay(120);
    scope.abort();
    await blocker.query('COMMIT');
    await Promise.all([expired, cancelled]);
    assert.equal(await store.findAccessToken(short.tokenHash), null);
    assert.equal(await store.findAccessToken(second.tokenHash), null);
  } finally {
    scope.dispose();
    blocker.release(true);
    await store.close();
    await pool.end();
  }
});

integration('PostgreSQL contract, consent, revocation and cleanup on independent pools', async () => {
  assert.ok(url);
  const pool = new Pool({ connectionString: url, max: 4, connectionTimeoutMillis: 3000 });
  const other = new Pool({ connectionString: url, max: 2, connectionTimeoutMillis: 3000 });
  const first = createPostgresStore({ pool });
  const second = createPostgresStore({ pool: other });
  try {
    await independentStores(first, second);
    await testStorageAdapter({ capabilities, createStore() { return createPostgresStore({ pool, initializeSchema: false }); } });
    const data = records();
    const expired = { ...data.transaction, issuedAt: data.now - 2000, expiresAt: data.now - 1000 };
    await second.saveAuthorizationTransaction(expired);
    await second.saveAccessToken(data.access);
    await second.pruneExpired();
    assert.equal(await second.findAuthorizationTransaction(expired.transactionHash), null);
    assert.deepEqual(await second.findAccessToken(data.access.tokenHash), data.access);
  } finally {
    await Promise.all([first.close(), second.close()]);
    await Promise.all([pool.end(), other.end()]);
  }
});
