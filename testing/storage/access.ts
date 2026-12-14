import assert from 'node:assert/strict';
import type { AccessTokenStore } from 'oauth20-provider/storage';
import { createOperation } from '../../src/core/operation.ts';
import { records } from './records.ts';

export async function checkAccess(store: AccessTokenStore): Promise<void> {
  const { access } = records();
  const scopes = [...access.scopes];
  assert.equal(await store.findAccessToken(access.tokenHash), null, 'Unknown hashes must return null');
  await store.saveAccessToken({ ...access, scopes });
  scopes.push('admin');
  const saved = await store.findAccessToken(access.tokenHash);
  assert.deepEqual(saved, access, 'Inputs must be copied before persistence');
  if (saved && !Object.isFrozen(saved.scopes)) (saved.scopes as string[]).push('admin');
  await assert.rejects(store.saveAccessToken({ ...access, clientId: 'other' }), 'Duplicate hashes must fail');
  assert.deepEqual(await store.findAccessToken(access.tokenHash), access, 'The saved record must remain isolated');

  const pending = records().access;
  const operation = createOperation(5_000);
  try {
    operation.abort();
    await assert.rejects(store.saveAccessToken(pending, operation.context), 'Cancelled writes must reject');
    assert.equal(await store.findAccessToken(pending.tokenHash), null, 'Cancelled writes must not persist');
  } finally { operation.dispose(); }
}
