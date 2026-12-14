import test from 'node:test';
import assert from 'node:assert/strict';
import type { AccessTokenRecord } from '../../../src/index.ts';
import { createMemoryStore } from './store.ts';

function record(scopes: string[] = ['read']): AccessTokenRecord {
  return {
    tokenHash: 'hashed-token', grantId: 'grant-1', clientId: 'client', scopes,
    resource: 'https://api.example', issuedAt: 1000, expiresAt: 2000,
  };
}

test('memory storage persists normalized records and reports unknown hashes as null', async () => {
  const store = createMemoryStore();
  await store.init?.();
  assert.equal(await store.findAccessToken('unknown'), null);
  const input = record();
  await store.saveAccessToken(input);
  assert.deepEqual(await store.findAccessToken(input.tokenHash), input);
});

test('memory records cannot be changed through the original input or a returned value', async () => {
  const store = createMemoryStore();
  const scopes = ['read'];
  const input = record(scopes);
  await store.saveAccessToken(input);
  scopes.push('write');
  const result = await store.findAccessToken(input.tokenHash);
  assert.ok(result);
  assert.deepEqual(result.scopes, ['read']);
  assert.equal(Object.isFrozen(result), true);
  assert.equal(Object.isFrozen(result.scopes), true);
  assert.throws(() => (result.scopes as string[]).push('admin'), TypeError);
  assert.deepEqual((await store.findAccessToken(input.tokenHash))!.scopes, ['read']);
});

test('separate memory stores do not share records', async () => {
  const first = createMemoryStore();
  const second = createMemoryStore();
  await first.saveAccessToken(record());
  assert.equal(await second.findAccessToken('hashed-token'), null);
});

test('a duplicate token hash never overwrites the existing grant', async () => {
  const store = createMemoryStore();
  await store.saveAccessToken(record());
  await assert.rejects(store.saveAccessToken({ ...record(), clientId: 'attacker-client' }));
  assert.equal((await store.findAccessToken('hashed-token'))!.clientId, 'client');
});

test('parallel saves keep independent grants, even for the same client', async () => {
  const store = createMemoryStore();
  await Promise.all(Array.from({ length: 12 }, (_, index) => store.saveAccessToken({
    ...record(), tokenHash: 'hash-' + index, grantId: 'grant-' + index,
  })));
  const results = await Promise.all(Array.from({ length: 12 }, (_, index) => store.findAccessToken('hash-' + index)));
  assert.equal(new Set(results.map(value => value!.grantId)).size, 12);
});

test('closing the store is idempotent and stops lookup, save and reinitialization', async () => {
  const store = createMemoryStore();
  await store.saveAccessToken(record());
  await store.close?.();
  await store.close?.();
  await assert.rejects(store.findAccessToken('hashed-token'));
  await assert.rejects(store.saveAccessToken(record()));
  if (store.init) await assert.rejects(store.init());
});
