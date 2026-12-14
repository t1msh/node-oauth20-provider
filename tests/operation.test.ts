import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { getEventListeners } from 'node:events';
import { access, mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';
import { createOperation, validateTimeout } from '../src/core/operation.ts';
import { OperationCancelledError, OperationTimeoutError } from '../src/core/errors.ts';
import type { AccessTokenRecord, AuthorizationCodeRecord, AuthorizationTransaction, OperationContext, ServerPolicy } from '../src/index.ts';
import { createMemoryStore } from '../adapters/storage/memory/store.ts';
import { createSqliteStore } from '../adapters/storage/sqlite/store.ts';
import { createAuthorizationServer } from '../src/index.ts';

function deferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (error: unknown) => void;
  const promise = new Promise<T>((yes, no) => { resolve = yes; reject = no; });
  return { promise, resolve, reject };
}
function record(): AccessTokenRecord {
  return { tokenHash: 'access', grantId: 'grant', clientId: 'client', subjectId: 'user', scopes: ['read'],
    resource: 'urn:api', issuedAt: 2000, expiresAt: 10_000 };
}
function transaction(): AuthorizationTransaction {
  return { transactionHash: 'transaction', version: 'transaction-version', csrfHash: 'csrf', sessionHash: 'session',
    clientId: 'client', subjectId: 'user', scopes: ['read'], resource: 'urn:api', redirectUri: 'https://client.example/cb',
    codeChallenge: 'challenge', issuedAt: 1000, expiresAt: 10_000 };
}
function code(): AuthorizationCodeRecord {
  return { codeHash: 'code', version: 'code-version', grantId: 'grant', clientId: 'client', subjectId: 'user',
    scopes: ['read'], resource: 'urn:api', redirectUri: 'https://client.example/cb', codeChallenge: 'challenge',
    issuedAt: 2000, expiresAt: 10_000 };
}

test('operation timeout configuration is bounded and requires positive integer milliseconds', () => {
  assert.equal(validateTimeout(1), 1);
  assert.equal(validateTimeout(2_147_483_647), 2_147_483_647);
  for (const value of [0, -1, 1.5, NaN, Infinity, 2_147_483_648]) assert.throws(() => validateTimeout(value), TypeError);
  assert.throws(() => createOperation(100, { timeoutMs: 0 }), TypeError);
});

test('read hooks observe a shorter request deadline and late results cannot resume cancelled work', async () => {
  const operation = createOperation(1000, { timeoutMs: 20 });
  const pending = deferred<string>();
  let writes = 0;
  try {
    const flow = async () => {
      await operation.read(() => pending.promise);
      await operation.write(() => { writes++; });
    };
    await assert.rejects(flow(), OperationTimeoutError);
    pending.resolve('late');
    await delay(10);
    assert.equal(writes, 0);
    assert.equal(operation.context.signal.aborted, true);
  } finally { operation.dispose(); }
});

test('a request timeout cannot lengthen the server timeout', async () => {
  const operation = createOperation(20, { timeoutMs: 1000 });
  try { await assert.rejects(operation.read(() => new Promise(() => {})), OperationTimeoutError); }
  finally { operation.dispose(); }
});

test('late read rejection is consumed after cancellation', async () => {
  const operation = createOperation(20);
  const pending = deferred<string>();
  try {
    await assert.rejects(operation.read(() => pending.promise), OperationTimeoutError);
    pending.reject(new Error('late hook failure'));
    await delay(10);
  } finally { operation.dispose(); }
});

test('read preserves synchronous exceptions and undefined rejection reasons', async () => {
  const operation = createOperation(1000);
  try {
    const expected = new Error('hook failed');
    await assert.rejects(operation.read(() => { throw expected; }), error => error === expected);
    let rejected = false;
    await operation.read(() => Promise.reject(undefined)).catch(error => { rejected = true; assert.equal(error, undefined); });
    assert.equal(rejected, true);
  } finally { operation.dispose(); }
});

test('external cancellation is sanitized and prevents hooks or writes from starting', async () => {
  const controller = new AbortController();
  controller.abort(new Error('private caller reason'));
  const operation = createOperation(1000, { signal: controller.signal });
  let calls = 0;
  try {
    await assert.rejects(operation.read(() => { calls++; }), OperationCancelledError);
    await assert.rejects(operation.write(() => { calls++; }), OperationCancelledError);
    assert.equal(calls, 0);
    assert.ok(operation.context.signal.reason instanceof OperationCancelledError);
    assert.equal(String(operation.context.signal.reason).includes('private caller reason'), false);
  } finally { operation.dispose(); }
});

test('aborting one operation does not cancel another concurrent operation', async () => {
  const first = createOperation(1000);
  const second = createOperation(1000);
  try {
    first.abort();
    await assert.rejects(first.read(() => 'first'), OperationCancelledError);
    assert.equal(await second.read(() => 'second'), 'second');
    assert.equal(second.context.signal.aborted, false);
  } finally { first.dispose(); second.dispose(); }
});

test('write waits for an uncooperative commit outcome instead of returning an early timeout', async () => {
  const operation = createOperation(20);
  const commit = deferred<string>();
  let settled = false;
  try {
    const result = operation.write(() => commit.promise);
    void result.then(() => { settled = true; });
    await delay(35);
    assert.equal(operation.context.signal.aborted, true);
    assert.equal(settled, false);
    commit.resolve('known committed result');
    assert.equal(await result, 'known committed result');
  } finally { operation.dispose(); }
});

test('cooperative persistence rolls back when cancellation is observed before commit', async () => {
  const operation = createOperation(20);
  let committed = false;
  try {
    await assert.rejects(operation.write(async () => {
      await delay(35);
      operation.context.throwIfAborted();
      committed = true;
    }), OperationTimeoutError);
    assert.equal(committed, false);
  } finally { operation.dispose(); }
});

test('manual deadline checkpoints work while synchronous work blocks timer callbacks', () => {
  const operation = createOperation(10);
  try {
    const end = performance.now() + 20;
    while (performance.now() < end) { /* Simulate a synchronous native driver. */ }
    assert.equal(operation.context.signal.aborted, false);
    assert.throws(() => operation.context.throwIfAborted(), OperationTimeoutError);
    assert.equal(operation.context.signal.aborted, true);
  } finally { operation.dispose(); }
});

test('dispose clears deadline timers and disconnects external abort listeners', async () => {
  const controller = new AbortController();
  const operation = createOperation(10, { signal: controller.signal });
  operation.dispose(); operation.dispose();
  controller.abort();
  await delay(20);
  assert.equal(operation.context.signal.aborted, false);
  assert.ok(operation.durationMs() >= 0);
});

test('dependency binding failures dispose the request scope and external abort listener', async () => {
  const controller = new AbortController();
  const original = getEventListeners(controller.signal, 'abort').length;
  let lookups = 0;
  const server = createAuthorizationServer({
    store: createMemoryStore(), resource: 'urn:api', operationTimeoutMs: 100,
    clients: { async findClient() { lookups++; return null; } },
    async authenticateClient() { return false; },
    policy: { get authorizeClientCredentials(): NonNullable<ServerPolicy['authorizeClientCredentials']> {
      throw new Error('private binding failure');
    } },
  });
  try {
    const result = await server.token({ signal: controller.signal, method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded',
        authorization: 'Basic ' + Buffer.from('client:secret').toString('base64') },
      body: 'grant_type=client_credentials' });
    assert.equal(result.status, 500);
    assert.equal(JSON.stringify(result).includes('private binding failure'), false);
    assert.equal(lookups, 0);
    assert.equal(getEventListeners(controller.signal, 'abort').length, original);
    await server.close();
    assert.equal(getEventListeners(controller.signal, 'abort').length, original);
  } finally { controller.abort(); await server.close(); }
});

test('memory storage rechecks cancellation after normalizing input and before mutation', async () => {
  const store = createMemoryStore();
  const operation = createOperation(10);
  const input = { ...record(), get scopes() {
    const end = performance.now() + 20;
    while (performance.now() < end) { /* Normalization takes past the deadline. */ }
    return ['read'];
  } };
  try {
    await assert.rejects(store.saveAccessToken(input, operation.context), OperationTimeoutError);
    assert.equal(await store.findAccessToken(input.tokenHash), null);
  } finally { operation.dispose(); await store.close?.(); }
});

test('cancelled store operations cannot mutate, prune or close active SQLite state', async () => {
  const store = createSqliteStore({ filename: ':memory:', clock: () => 3000 });
  const operation = createOperation(1000); operation.abort();
  try {
    await store.init?.();
    await store.saveAccessToken(record());
    await assert.rejects(store.saveAuthorizationTransaction(transaction(), operation.context), OperationCancelledError);
    await assert.rejects(store.saveAccessToken({ ...record(), tokenHash: 'late' }, operation.context), OperationCancelledError);
    await assert.rejects(store.revokeGrant(record(), operation.context), OperationCancelledError);
    await assert.rejects(store.saveConsent({ subjectId: 'user', clientId: 'client', resource: 'urn:api', scopes: ['read'], expiresAt: 5000 }, operation.context), OperationCancelledError);
    await assert.rejects(store.pruneExpired(operation.context), OperationCancelledError);
    await assert.rejects(async () => store.close?.(operation.context), OperationCancelledError);
    assert.ok(await store.findAccessToken('access'));
    assert.equal(await store.findAccessToken('late'), null);
    assert.equal(await store.findAuthorizationTransaction('transaction'), null);
  } finally { operation.dispose(); await store.close?.(); }
});

test('cancelling one SQLite init caller does not cancel initialization shared by another caller', async () => {
  const store = createSqliteStore({ filename: ':memory:', clock: () => 3000 });
  const operation = createOperation(1000);
  try {
    const cancelled = store.init?.(operation.context);
    operation.abort();
    const ready = store.init?.();
    await assert.rejects(async () => cancelled, OperationCancelledError);
    await ready;
    await store.saveAccessToken(record());
    assert.ok(await store.findAccessToken('access'));
  } finally { operation.dispose(); await store.close?.(); }
});

test('SQLite rolls back token insertion and code consumption when cancellation occurs before COMMIT', async () => {
  let armed = false;
  let cancelled = false;
  const store = createSqliteStore({ filename: ':memory:', clock: () => { if (armed) cancelled = true; return 3000; } });
  const guard: OperationContext = {
    signal: new AbortController().signal, deadlineAt: Date.now() + 1000,
    throwIfAborted() { if (cancelled) throw new OperationTimeoutError(); },
  };
  try {
    await store.saveAuthorizationTransaction(transaction());
    assert.equal(await store.completeAuthorizationTransaction({ transactionHash: 'transaction', version: 'transaction-version', now: 3000, code: code() }), true);
    armed = true;
    await assert.rejects(store.redeemAuthorizationCode({ codeHash: 'code', version: 'code-version', now: 3000, accessToken: record() }, guard), OperationTimeoutError);
    armed = false;
    assert.equal(await store.findAccessToken('access'), null);
    assert.equal(await store.redeemAuthorizationCode({ codeHash: 'code', version: 'code-version', now: 3000, accessToken: record() }), 'issued');
  } finally { await store.close?.(); }
});

test('SQLite observes a deadline after a real write-lock wait even though its timer was blocked', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'oauth-deadline-lock-'));
  const filename = join(directory, 'oauth.sqlite');
  const ready = join(directory, 'locked');
  const store = createSqliteStore({ filename, busyTimeoutMs: 2000 });
  await store.init?.();
  const worker = fileURLToPath(new URL('./fixtures/sqlite-lock-worker.ts', import.meta.url));
  const child = spawn(process.execPath, [worker, filename, ready], { stdio: ['ignore', 'ignore', 'pipe'] });
  let stderr = '';
  child.stderr.on('data', value => { stderr += String(value); });
  const exited = new Promise<void>((resolveExit, reject) => {
    child.once('error', reject);
    child.once('exit', (value, signal) => value === 0 ? resolveExit() : reject(new Error(`Lock worker ${value}/${signal}: ${stderr}`)));
  });
  void exited.catch(() => {});
  let operation: ReturnType<typeof createOperation> | undefined;
  try {
    const deadline = Date.now() + 10_000;
    while (true) {
      try { await access(ready); break; } catch {
        if (child.exitCode !== null) { await exited; throw new Error('Lock worker exited before barrier'); }
        if (Date.now() >= deadline) throw new Error('Lock worker startup timed out');
        await delay(5);
      }
    }
    operation = createOperation(20);
    await assert.rejects(operation.write(() => store.saveAccessToken({ ...record(), issuedAt: Date.now(), expiresAt: Date.now() + 60_000 }, operation!.context)), OperationTimeoutError);
    assert.equal(await store.findAccessToken('access'), null);
    await exited;
  } finally {
    operation?.dispose();
    if (child.exitCode === null && child.signalCode === null) child.kill('SIGKILL');
    await exited.catch(() => {});
    await store.close?.();
    await rm(directory, { recursive: true, force: true });
  }
});
