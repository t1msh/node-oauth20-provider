import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { prepareCode } from '../../../testing/storage/authorization.ts';
import { records, uniqueHash } from '../../../testing/storage/records.ts';
import { extended, sharedExtensions } from '../../../tests/fixtures/extensions.ts';
import { fetchFlow } from '../../../tests/fixtures/fetch.ts';
import type { AtomicStore } from './atomic/contracts.ts';

export const capabilities = ['accessToken', 'authorizationCode', 'refreshToken'] as const;

export async function independentStores(first: AtomicStore, second: AtomicStore): Promise<void> {
  await Promise.all([first.init(), second.init(), first.init()]);
  const { transaction, code, now } = records();
  await first.saveAuthorizationTransaction(transaction);
  const consent = { ...transaction, expiresAt: now + 60_000 };
  await first.saveConsent(consent);
  const version = (await second.findConsent(consent))?.version;
  assert.ok(version);
  await second.saveConsent({ ...consent, revokedAt: now });
  const approve = { transactionHash: transaction.transactionHash, version: transaction.version, now, code };
  assert.equal(await first.completeAuthorizationTransaction({ ...approve, expectedConsentVersion: version }), false);
  assert.equal(await first.findAuthorizationCode(code.codeHash), null);
  await second.saveConsent(consent);
  const current = (await first.findConsent(consent))?.version;
  assert.ok(current && current !== version);
  assert.equal(await first.completeAuthorizationTransaction({ ...approve, expectedConsentVersion: current }), true);
  const denial = records().transaction;
  await first.saveAuthorizationTransaction(denial);
  const deny = { transactionHash: denial.transactionHash, version: denial.version, now };
  assert.equal(await second.completeAuthorizationTransaction(deny), true);
  assert.equal(await first.completeAuthorizationTransaction(deny), false);

  const replay = await prepareCode(first);
  const exchange = { codeHash: replay.code.codeHash, version: replay.code.version,
    now: replay.now, accessToken: replay.access, refreshToken: replay.refresh };
  assert.equal(await first.redeemAuthorizationCode(exchange), 'issued');
  assert.equal(await second.redeemAuthorizationCode({ ...exchange, version: 'wrong' }), 'invalid');
  assert.deepEqual(await first.findActiveRefreshToken(replay.refresh.tokenHash), replay.refresh);
  assert.equal(await second.redeemAuthorizationCode({ ...exchange, now: replay.code.expiresAt }), 'reused');
  assert.equal(await first.findActiveRefreshToken(replay.refresh.tokenHash), null);

  const data = await prepareCode(first);
  const { access, refresh } = data;
  assert.equal(await second.redeemAuthorizationCode({ codeHash: data.code.codeHash, version: data.code.version,
    now: data.now, accessToken: access, refreshToken: refresh }), 'issued');
  const next = { ...refresh, tokenHash: uniqueHash(), version: randomUUID() };
  const rotate = { tokenHash: refresh.tokenHash, version: refresh.version, now: data.now,
    accessToken: { ...access, tokenHash: uniqueHash() }, refreshToken: next };
  await Promise.all([first.rotateRefreshToken(rotate), second.revokeGrant(refresh)]);
  assert.equal(await first.findActiveRefreshToken(next.tokenHash), null);
  assert.equal(await second.findActiveRefreshToken(refresh.tokenHash), null);
  assert.equal(await first.findAccessToken(rotate.accessToken.tokenHash), null);

  const a = records().access;
  const b = { ...a, issuer: 'https://other.example', tokenHash: uniqueHash() };
  await first.saveAccessToken(a);
  await second.saveAccessToken(b);
  await first.revokeGrant(a);
  assert.deepEqual(await second.findAccessToken(b.tokenHash), b);
  await sharedExtensions(extended(first), extended(second));
  await fetchFlow(first);
  await Promise.all([first.close(), first.close()]);
  await assert.rejects(first.init(), /closed/);
  await assert.rejects(first.findAccessToken(b.tokenHash), /closed/);
  assert.deepEqual(await second.findAccessToken(b.tokenHash), b);
}
