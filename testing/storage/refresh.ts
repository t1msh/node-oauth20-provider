import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import type { RefreshTokenStore, RotateRefreshTokenInput } from 'oauth20-provider/storage';
import { prepareCode } from './authorization.ts';
import { uniqueHash } from './records.ts';

export async function checkRefresh(store: RefreshTokenStore): Promise<void> {
  const { code, access, refresh, now } = await prepareCode(store);
  assert.equal(await store.redeemAuthorizationCode({
    codeHash: code.codeHash, version: code.version, now, accessToken: access, refreshToken: refresh,
  }), 'issued');
  assert.deepEqual(await store.findRefreshToken(refresh.tokenHash), refresh);
  if (store.findActiveRefreshToken) assert.deepEqual(await store.findActiveRefreshToken(refresh.tokenHash), refresh);
  function rotation(): RotateRefreshTokenInput {
    return {
      tokenHash: refresh.tokenHash, version: refresh.version, now,
      accessToken: { ...access, tokenHash: uniqueHash() },
      refreshToken: { ...refresh, tokenHash: uniqueHash(), version: randomUUID() },
    };
  }
  const first = rotation();
  const second = rotation();
  assert.equal(await store.rotateRefreshToken({
    ...first, accessToken: { ...first.accessToken, tenantId: 'other' },
  }), 'invalid');
  assert.equal(await store.rotateRefreshToken({
    ...first, refreshToken: { ...first.refreshToken, familyExpiresAt: refresh.familyExpiresAt + 1 },
  }), 'invalid');
  await assert.rejects(store.rotateRefreshToken({
    ...first, refreshToken: { ...first.refreshToken, tokenHash: refresh.tokenHash },
  }), 'A successor collision must roll back the access insert and predecessor consumption');
  assert.equal(await store.findAccessToken(first.accessToken.tokenHash), null);
  assert.equal(await store.findRefreshToken(first.refreshToken.tokenHash), null);
  const outcomes = await Promise.all([store.rotateRefreshToken(first), store.rotateRefreshToken(second)]);
  assert.deepEqual([...outcomes].sort(), ['issued', 'reused'], 'Exactly one concurrent rotation must win');
  const winner = outcomes[0] === 'issued' ? first : second;
  const loser = winner === first ? second : first;
  assert.equal(await store.findAccessToken(access.tokenHash), null);
  assert.equal(await store.findAccessToken(winner.accessToken.tokenHash), null);
  assert.equal(await store.findAccessToken(loser.accessToken.tokenHash), null);
  if (store.findActiveRefreshToken) {
    assert.equal(await store.findActiveRefreshToken(refresh.tokenHash), null);
    assert.equal(await store.findActiveRefreshToken(winner.refreshToken.tokenHash), null);
  }
  const next = rotation();
  assert.equal(await store.rotateRefreshToken({
    ...next, tokenHash: winner.refreshToken.tokenHash, version: winner.refreshToken.version,
  }), 'invalid', 'Replay must revoke the successor as well');
  await checkExplicitRevocation(store);
}

async function checkExplicitRevocation(store: RefreshTokenStore): Promise<void> {
  const { code, access, refresh, now } = await prepareCode(store);
  assert.equal(await store.redeemAuthorizationCode({
    codeHash: code.codeHash, version: code.version, now, accessToken: access, refreshToken: refresh,
  }), 'issued');
  const successor = { ...refresh, tokenHash: uniqueHash(), version: randomUUID() };
  const nextAccess = { ...access, tokenHash: uniqueHash() };
  assert.equal(await store.rotateRefreshToken({
    tokenHash: refresh.tokenHash, version: refresh.version, now,
    accessToken: nextAccess, refreshToken: successor,
  }), 'issued');
  assert.deepEqual(await store.findRefreshToken(successor.tokenHash), successor);
  if (store.findActiveRefreshToken) {
    assert.equal(await store.findActiveRefreshToken(refresh.tokenHash), null);
    assert.deepEqual(await store.findActiveRefreshToken(successor.tokenHash), successor);
  }
  assert.deepEqual(await store.findAccessToken(nextAccess.tokenHash), nextAccess);
  await store.revokeGrant({ grantId: access.grantId, clientId: access.clientId, tenantId: 'other' });
  assert.deepEqual(await store.findAccessToken(access.tokenHash), access, 'Revocation must respect tenant boundaries');
  await store.revokeGrant(access);
  assert.equal(await store.findAccessToken(access.tokenHash), null, 'Explicit revocation must hide access');
  assert.equal(await store.findAccessToken(nextAccess.tokenHash), null);
  assert.equal(await store.rotateRefreshToken({
    tokenHash: successor.tokenHash, version: successor.version, now,
    accessToken: { ...access, tokenHash: uniqueHash() },
    refreshToken: { ...refresh, tokenHash: uniqueHash(), version: randomUUID() },
  }), 'invalid', 'Explicit revocation must prevent rotation');
}
