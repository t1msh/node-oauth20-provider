import assert from 'node:assert/strict';
import test from 'node:test';
import { testStorageAdapter } from '../testing/index.ts';
import { createMemoryStore } from '../adapters/storage/memory/store.ts';
import { createSqliteStore } from '../adapters/storage/sqlite/store.ts';
import { createCustomStore } from '../examples/custom-storage/store.ts';
import { createDemoBackend } from '../examples/custom-storage/backend.ts';

const capabilities = ['accessToken', 'authorizationCode', 'refreshToken'] as const;

test('the public contract suite accepts the memory adapter', async () => {
  await testStorageAdapter({ createStore: createMemoryStore, capabilities });
});

test('the public contract suite accepts the SQLite adapter', async () => {
  await testStorageAdapter({ createStore() { return createSqliteStore({ filename: ':memory:' }); }, capabilities });
});

test('a custom access-only store can run the minimal contract', async () => {
  await testStorageAdapter({
    async createStore() { return createCustomStore(createDemoBackend()); },
    capabilities: ['accessToken'],
  });
});

test('the contract rejects a store that cannot revoke a grant', async () => {
  await assert.rejects(testStorageAdapter({
    capabilities,
    createStore() { return { ...createMemoryStore(), async revokeGrant() {} }; },
  }), /Explicit revocation must hide access/);
});

test('the suite detects a store that overwrites duplicate hashes and closes it on failure', async () => {
  let closed = false;
  const memory = createMemoryStore();
  await assert.rejects(testStorageAdapter({
    capabilities: ['accessToken'],
    createStore() {
      return {
        ...memory,
        async saveAccessToken(record) {
          if (!await memory.findAccessToken(record.tokenHash)) await memory.saveAccessToken(record);
        },
        async close() { closed = true; await memory.close?.(); },
      };
    },
  }), /Duplicate hashes/);
  assert.equal(closed, true);
});
