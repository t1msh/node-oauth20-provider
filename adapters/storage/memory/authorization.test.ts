import test from 'node:test';
import assert from 'node:assert/strict';
import type { AccessTokenRecord, AuthorizationCodeRecord, AuthorizationTransaction } from '../../../src/index.ts';
import { createMemoryStore } from './store.ts';

function transaction(overrides: Partial<AuthorizationTransaction> = {}): AuthorizationTransaction {
  return {
    transactionHash: 'transaction-hash', version: 'transaction-version', csrfHash: 'csrf-hash',
    sessionHash: 'session-hash', subjectId: 'alice', clientId: 'client', tenantId: 'tenant',
    scopes: ['read', 'write'], resource: 'https://api.example', redirectUri: 'https://client.example/callback',
    state: 'client-state', codeChallenge: 'challenge', issuedAt: 1000, expiresAt: 10_000, ...overrides,
  };
}
function code(overrides: Partial<AuthorizationCodeRecord> = {}): AuthorizationCodeRecord {
  return {
    codeHash: 'code-hash', version: 'code-version', grantId: 'grant', clientId: 'client',
    subjectId: 'alice', tenantId: 'tenant', scopes: ['read'], resource: 'https://api.example',
    redirectUri: 'https://client.example/callback', codeChallenge: 'challenge', issuedAt: 2000,
    expiresAt: 5000, ...overrides,
  };
}
function token(overrides: Partial<AccessTokenRecord> = {}): AccessTokenRecord {
  return {
    tokenHash: 'token-hash', grantId: 'grant', clientId: 'client', subjectId: 'alice', tenantId: 'tenant',
    scopes: ['read'], resource: 'https://api.example', issuedAt: 2500, expiresAt: 60_000, ...overrides,
  };
}
async function prepared() {
  const store = createMemoryStore();
  await store.saveAuthorizationTransaction(transaction());
  assert.equal(await store.completeAuthorizationTransaction({
    transactionHash: 'transaction-hash', version: 'transaction-version', now: 2000, code: code(),
  }), true);
  return store;
}

test('authorization transactions and code bindings are isolated immutable snapshots', async () => {
  const store = createMemoryStore();
  const requested = ['read', 'write'];
  await store.saveAuthorizationTransaction(transaction({ scopes: requested }));
  requested.push('admin');
  const saved = await store.findAuthorizationTransaction('transaction-hash');
  assert.ok(saved);
  assert.deepEqual(saved.scopes, ['read', 'write']);
  assert.ok(Object.isFrozen(saved) && Object.isFrozen(saved.scopes));
  assert.throws(() => (saved.scopes as string[]).push('admin'), TypeError);
  const granted = ['read'];
  assert.equal(await store.completeAuthorizationTransaction({
    transactionHash: saved.transactionHash, version: saved.version, now: 2000, code: code({ scopes: granted }),
  }), true);
  granted.push('admin');
  assert.equal(await store.findAuthorizationTransaction(saved.transactionHash), null);
  const savedCode = await store.findAuthorizationCode('code-hash');
  assert.ok(savedCode);
  assert.deepEqual(savedCode.scopes, ['read']);
  assert.ok(Object.isFrozen(savedCode) && Object.isFrozen(savedCode.scopes));
  assert.equal(await createMemoryStore().findAuthorizationCode('code-hash'), null);
});

test('concurrent approval of one transaction saves exactly one authorization code', async () => {
  const store = createMemoryStore();
  await store.saveAuthorizationTransaction(transaction());
  const results = await Promise.all(['a', 'b'].map(suffix => store.completeAuthorizationTransaction({
    transactionHash: 'transaction-hash', version: 'transaction-version', now: 2000,
    code: code({ codeHash: 'code-' + suffix }),
  })));
  assert.deepEqual(results, [true, false]);
  const codes = await Promise.all(['a', 'b'].map(suffix => store.findAuthorizationCode('code-' + suffix)));
  assert.equal(codes.filter(Boolean).length, 1);
});

test('denial consumes a transaction without creating a code', async () => {
  const store = createMemoryStore();
  await store.saveAuthorizationTransaction(transaction());
  const input = { transactionHash: 'transaction-hash', version: 'transaction-version', now: 2000 };
  assert.equal(await store.completeAuthorizationTransaction(input), true);
  assert.equal(await store.completeAuthorizationTransaction({ ...input, code: code() }), false);
  assert.equal(await store.findAuthorizationTransaction(input.transactionHash), null);
  assert.equal(await store.findAuthorizationCode('code-hash'), null);
});

test('completion checks version and exact expiry without consuming a rejected transaction', async () => {
  const store = createMemoryStore();
  await store.saveAuthorizationTransaction(transaction());
  for (const input of [
    { transactionHash: 'unknown', version: 'transaction-version', now: 2000 },
    { transactionHash: 'transaction-hash', version: 'changed', now: 2000 },
    { transactionHash: 'transaction-hash', version: 'transaction-version', now: 999 },
    { transactionHash: 'transaction-hash', version: 'transaction-version', now: 10_000 },
    { transactionHash: 'transaction-hash', version: 'transaction-version', now: Number.NaN },
  ]) assert.equal(await store.completeAuthorizationTransaction(input), false);
  assert.ok(await store.findAuthorizationTransaction('transaction-hash'));
  assert.equal(await store.completeAuthorizationTransaction({
    transactionHash: 'transaction-hash', version: 'transaction-version', now: 2000, code: code(),
  }), true);
});

test('a code must retain transaction bindings and can only narrow scopes', async () => {
  const store = createMemoryStore();
  await store.saveAuthorizationTransaction(transaction());
  const input = { transactionHash: 'transaction-hash', version: 'transaction-version', now: 2000 };
  for (const changed of [
    { subjectId: 'bob' }, { clientId: 'attacker' }, { tenantId: 'other' }, { resource: 'https://other.example' },
    { redirectUri: 'https://attacker.example/callback' }, { codeChallenge: 'other' }, { scopes: ['admin'] },
    { issuedAt: 999 }, { expiresAt: 2000 },
  ]) {
    assert.equal(await store.completeAuthorizationTransaction({ ...input, code: code(changed) }), false);
    assert.equal(await store.findAuthorizationCode('code-hash'), null);
  }
  assert.equal(await store.completeAuthorizationTransaction({ ...input, code: code({ scopes: ['read'] }) }), true);
});

test('a code hash collision rolls back transaction consumption', async () => {
  const store = await prepared();
  await store.saveAuthorizationTransaction(transaction({ transactionHash: 'second-transaction' }));
  const input = { transactionHash: 'second-transaction', version: 'transaction-version', now: 2000 };
  await assert.rejects(store.completeAuthorizationTransaction({ ...input, code: code() }), /collision/);
  assert.ok(await store.findAuthorizationTransaction(input.transactionHash));
  assert.equal(await store.completeAuthorizationTransaction({ ...input, code: code({ codeHash: 'second-code' }) }), true);
});

test('code redemption saves the token and retains consumed code bindings for replay detection', async () => {
  const store = await prepared();
  assert.equal(await store.redeemAuthorizationCode({
    codeHash: 'code-hash', version: 'code-version', now: 2500, accessToken: token(),
  }), 'issued');
  const access = await store.findAccessToken('token-hash');
  assert.deepEqual(access, token());
  assert.ok(access && Object.isFrozen(access) && Object.isFrozen(access.scopes));
  assert.deepEqual(await store.findAuthorizationCode('code-hash'), code());
});

test('two concurrent code exchanges yield one token and detect replay across the shared store', async () => {
  const store = await prepared();
  const results = await Promise.all(['first', 'second'].map(tokenHash => store.redeemAuthorizationCode({
    codeHash: 'code-hash', version: 'code-version', now: 2500, accessToken: token({ tokenHash }),
  })));
  assert.deepEqual(results, ['issued', 'reused']);
  // Replay revokes the winning token rather than leaving it usable.
  assert.equal(await store.findAccessToken('first'), null);
  assert.equal(await store.findAccessToken('second'), null);
  assert.equal((await store.findAuthorizationCode('code-hash'))!.version, 'code-version');
});

test('invalid code bindings or expiry never consume a valid code or persist a token', async () => {
  const store = await prepared();
  const input = { codeHash: 'code-hash', version: 'code-version', now: 2500 };
  for (const changed of [
    { subjectId: 'bob' }, { clientId: 'attacker' }, { tenantId: 'other' }, { resource: 'https://other.example' },
    { grantId: 'other' }, { scopes: ['admin'] }, { issuedAt: 1000 }, { expiresAt: 2500 },
  ]) assert.equal(await store.redeemAuthorizationCode({ ...input, accessToken: token(changed) }), 'invalid');
  assert.equal(await store.redeemAuthorizationCode({ ...input, version: 'changed', accessToken: token() }), 'invalid');
  assert.equal(await store.redeemAuthorizationCode({ ...input, codeHash: 'unknown', accessToken: token() }), 'invalid');
  assert.equal(await store.redeemAuthorizationCode({ ...input, now: 5000, accessToken: token() }), 'invalid');
  assert.equal(await store.findAccessToken('token-hash'), null);
  assert.equal(await store.redeemAuthorizationCode({ ...input, accessToken: token() }), 'issued');
});

test('token collision leaves authorization code unconsumed and allows a clean retry', async () => {
  const store = await prepared();
  await store.saveAccessToken(token({ grantId: 'unrelated-grant' }));
  const input = { codeHash: 'code-hash', version: 'code-version', now: 2500 };
  await assert.rejects(store.redeemAuthorizationCode({ ...input, accessToken: token() }), /collision/);
  assert.equal((await store.findAccessToken('token-hash'))!.grantId, 'unrelated-grant');
  assert.equal(await store.redeemAuthorizationCode({ ...input, accessToken: token({ tokenHash: 'retry-hash' }) }), 'issued');
});

test('replay revocation affects the linked tenant/client grant only', async () => {
  const store = await prepared();
  const input = { codeHash: 'code-hash', version: 'code-version', now: 2500 };
  assert.equal(await store.redeemAuthorizationCode({ ...input, accessToken: token() }), 'issued');
  await store.saveAccessToken(token({ tokenHash: 'same-grant' }));
  await store.saveAccessToken(token({ tokenHash: 'other-grant', grantId: 'other' }));
  await store.saveAccessToken(token({ tokenHash: 'other-tenant', tenantId: 'other' }));
  await store.saveAccessToken(token({ tokenHash: 'other-client', clientId: 'other' }));
  assert.equal(await store.redeemAuthorizationCode({ ...input, accessToken: token({ tokenHash: 'attempt' }) }), 'reused');
  assert.equal(await store.findAccessToken('token-hash'), null);
  assert.equal(await store.findAccessToken('same-grant'), null);
  assert.ok(await store.findAccessToken('other-grant'));
  assert.ok(await store.findAccessToken('other-tenant'));
  assert.ok(await store.findAccessToken('other-client'));
});

test('a mismatched replay cannot revoke previously issued tokens', async () => {
  const store = await prepared();
  const input = { codeHash: 'code-hash', version: 'code-version', now: 2500 };
  assert.equal(await store.redeemAuthorizationCode({ ...input, accessToken: token() }), 'issued');
  assert.equal(await store.redeemAuthorizationCode({ ...input, accessToken: token({ tokenHash: 'attacker', clientId: 'other' }) }), 'invalid');
  assert.equal(await store.redeemAuthorizationCode({ ...input, version: 'other', accessToken: token({ tokenHash: 'attacker' }) }), 'invalid');
  assert.ok(await store.findAccessToken('token-hash'));
});

test('authorization operations reject access after store shutdown', async () => {
  const store = await prepared();
  await store.close?.();
  await assert.rejects(store.findAuthorizationTransaction('transaction-hash'));
  await assert.rejects(store.saveAuthorizationTransaction(transaction()));
  await assert.rejects(store.completeAuthorizationTransaction({ transactionHash: 'transaction-hash', version: 'transaction-version', now: 2000 }));
  await assert.rejects(store.findAuthorizationCode('code-hash'));
  await assert.rejects(store.redeemAuthorizationCode({ codeHash: 'code-hash', version: 'code-version', now: 2500, accessToken: token() }));
});
