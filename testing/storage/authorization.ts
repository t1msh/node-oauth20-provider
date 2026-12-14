import assert from 'node:assert/strict';
import type { AuthorizationCodeStore } from 'oauth20-provider/storage';
import { records, uniqueHash } from './records.ts';

export async function prepareCode(store: AuthorizationCodeStore) {
  const data = records();
  const { transaction, now, code } = data;
  await store.saveAuthorizationTransaction(transaction);
  const input = { transactionHash: transaction.transactionHash, version: transaction.version, now, code };
  assert.equal(await store.completeAuthorizationTransaction({ ...input, now: transaction.expiresAt }), false);
  assert.equal(await store.completeAuthorizationTransaction({ ...input, version: 'stale' }), false);
  const results = await Promise.all([
    store.completeAuthorizationTransaction(input), store.completeAuthorizationTransaction(input),
  ]);
  assert.deepEqual(results.sort(), [false, true], 'A transaction can be approved exactly once');
  assert.equal(await store.findAuthorizationTransaction(transaction.transactionHash), null);
  assert.deepEqual(await store.findAuthorizationCode(code.codeHash), code);
  return data;
}

export async function checkAuthorization(store: AuthorizationCodeStore): Promise<void> {
  const { now, code, access } = await prepareCode(store);
  const input = { codeHash: code.codeHash, version: code.version, now, accessToken: access };
  assert.equal(await store.redeemAuthorizationCode({ ...input, now: code.expiresAt }), 'invalid');
  assert.equal(await store.redeemAuthorizationCode({
    ...input, accessToken: { ...access, tenantId: 'other' },
  }), 'invalid');
  assert.equal(await store.findAccessToken(access.tokenHash), null);
  const collision = { ...access, tokenHash: uniqueHash(), grantId: 'unrelated' };
  await store.saveAccessToken(collision);
  await assert.rejects(store.redeemAuthorizationCode({
    ...input, accessToken: { ...access, tokenHash: collision.tokenHash },
  }), 'A collision must roll back code consumption');
  assert.equal(await store.redeemAuthorizationCode(input), 'issued');
  assert.deepEqual(await store.findAccessToken(access.tokenHash), access);
  assert.equal(await store.redeemAuthorizationCode({
    ...input, accessToken: { ...access, tokenHash: uniqueHash() },
  }), 'reused');
  assert.equal(await store.findAccessToken(access.tokenHash), null, 'Valid replay must revoke the linked grant');
  assert.deepEqual(await store.findAccessToken(collision.tokenHash), collision);
  const race = await prepareCode(store);
  const exchange = { codeHash: race.code.codeHash, version: race.code.version, now: race.now };
  const a = race.access;
  const b = { ...a, tokenHash: uniqueHash() };
  const outcomes = await Promise.all([
    store.redeemAuthorizationCode({ ...exchange, accessToken: a }),
    store.redeemAuthorizationCode({ ...exchange, accessToken: b }),
  ]);
  assert.deepEqual(outcomes.sort(), ['issued', 'reused'], 'Exactly one concurrent code exchange must win');
  assert.equal(await store.findAccessToken(a.tokenHash), null);
  assert.equal(await store.findAccessToken(b.tokenHash), null);
}
