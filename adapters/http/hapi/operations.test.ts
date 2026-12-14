import test from 'node:test';
import assert from 'node:assert/strict';
import { request as httpRequest } from 'node:http';
import type { RefreshTokenStore, OperationContext, RequestContext } from '../../../src/index.ts';
import { createMemoryStore } from '../../storage/memory/store.ts';
import { BASIC, CLIENT, FORM_HEADERS, authorizationUrl, deferred, delay, fixture, json, tokenInput } from './test-fixtures.ts';

test('hung context hooks time out without resuming core issuance after a late resolution', async () => {
  const context = deferred<RequestContext>();
  let operation: OperationContext | undefined;
  let lookedUp = false;
  const f = fixture({ adapter: { operationTimeoutMs: 20, getContext(_request, scope) { operation = scope; return context.promise; } },
    core: { clients: { async findClient() { lookedUp = true; return CLIENT; } } } });
  try {
    const response = await f.inject(tokenInput());
    assert.equal(response.statusCode, 500);
    assert.equal(json(response).error, 'server_error');
    assert.ok(operation?.signal.aborted);
    context.resolve({ attributes: { private: 'never persisted' } });
    await delay(10);
    assert.equal(lookedUp, false);
    assert.equal(response.payload.includes('never persisted'), false);
  } finally { context.resolve({}); await f.close(); }
});

test('hung identity hooks and rejected context hooks return sanitized OAuth errors', async () => {
  const identity = fixture({ adapter: { operationTimeoutMs: 15 }, getIdentity() { return new Promise(() => {}); } });
  const rejected = fixture({ adapter: { getContext() { throw new Error('private host secret'); } } });
  try {
    const missing = await identity.inject(authorizationUrl());
    assert.equal(missing.statusCode, 500);
    const failed = await rejected.inject(tokenInput());
    assert.equal(failed.statusCode, 500);
    assert.equal(failed.payload.includes('private host secret'), false);
  } finally { await identity.close(); await rejected.close(); }
});

test('host-hook elapsed time reduces the remaining core deadline', async () => {
  let budget = 0;
  const f = fixture({ adapter: { operationTimeoutMs: 100, async getContext() { await delay(35); return {}; } },
    core: { operationTimeoutMs: 10_000, clients: { async findClient(_id, _context, operation) {
      assert.ok(operation); budget = operation.deadlineAt - Date.now(); return CLIENT;
    } } } });
  try {
    assert.equal((await f.inject(tokenInput())).statusCode, 200);
    assert.ok(budget > 0 && budget < 90, 'remaining core budget: ' + budget);
  } finally { await f.close(); }
});

test('cooperative persistence settles rollback before the adapter reports timeout', async () => {
  const memory = createMemoryStore();
  const entered = deferred<void>();
  const aborted = deferred<void>();
  const rollback = deferred<void>();
  let settled = false;
  let committed = false;
  const f = fixture({ adapter: { operationTimeoutMs: 20 }, core: { store: { ...memory,
    async saveAccessToken(record, operation) {
      assert.ok(operation);
      entered.resolve();
      if (operation.signal.aborted) aborted.resolve();
      else operation.signal.addEventListener('abort', function cancelled() { aborted.resolve(); }, { once: true });
      await aborted.promise;
      await rollback.promise;
      operation.throwIfAborted();
      await memory.saveAccessToken(record); committed = true;
    },
  } as RefreshTokenStore } });
  try {
    const pending = f.inject(tokenInput()).then(function completed(response) { settled = true; return response; });
    await entered.promise; await aborted.promise; await delay(5);
    assert.equal(settled, false);
    rollback.resolve();
    const response = await pending;
    assert.equal(response.statusCode, 500);
    assert.equal(committed, false);
  } finally { rollback.resolve(); await f.close(); }
});

test('an unknown write outcome cannot become an early timeout followed by a late commit', async () => {
  const memory = createMemoryStore();
  const entered = deferred<void>();
  const release = deferred<void>();
  let settled = false;
  let committed = false;
  const f = fixture({ adapter: { operationTimeoutMs: 20 }, core: { store: { ...memory,
    async saveAccessToken(record) { entered.resolve(); await release.promise; await memory.saveAccessToken(record); committed = true; },
  } as RefreshTokenStore } });
  try {
    const pending = f.inject(tokenInput()).then(function completed(response) { settled = true; return response; });
    await entered.promise; await delay(35);
    assert.equal(settled, false);
    assert.equal(committed, false);
    release.resolve();
    const response = await pending;
    assert.equal(response.statusCode, 200);
    assert.equal(committed, true);
    assert.ok(json(response).access_token);
  } finally { release.resolve(); await f.close(); }
});

test('consent rendering is an awaited host response operation even after its deadline', async () => {
  const entered = deferred<void>();
  const release = deferred<void>();
  let operation: OperationContext | undefined;
  let settled = false;
  const f = fixture({ adapter: { operationTimeoutMs: 20 }, async renderConsent(_challenge, _request, h, scope) {
    operation = scope; entered.resolve(); await release.promise; return h.response('render completed').type('text/html');
  } });
  try {
    const pending = f.inject(authorizationUrl()).then(function completed(response) { settled = true; return response; });
    await entered.promise; await delay(35);
    assert.ok(operation?.signal.aborted);
    assert.equal(settled, false);
    release.resolve();
    const response = await pending;
    assert.equal(response.statusCode, 200);
    assert.equal(process.versions.bun ? response.applicationResult : response.payload, 'render completed');
    assert.equal(response.headers['cache-control'], 'no-store');
  } finally { release.resolve(); await f.close(); }
});

test('cooperative consent rendering observes cancellation and exposes no host error details', async () => {
  const f = fixture({ adapter: { operationTimeoutMs: 20 }, renderConsent(_challenge, _request, _h, operation) {
    assert.ok(operation);
    return new Promise(function rendering(_resolve, reject) {
      operation!.signal.addEventListener('abort', function cancelled() { reject(new Error('private renderer secret')); }, { once: true });
    });
  } });
  try {
    const response = await f.inject(authorizationUrl());
    assert.equal(response.statusCode, 500);
    assert.equal(response.payload.includes('private renderer secret'), false);
  } finally { await f.close(); }
});

test('Hapi real HTTP disconnect cancels pending lookup and never resumes a credential write', async () => {
  const entered = deferred<void>();
  const lookup = deferred<typeof CLIENT>();
  let operation: OperationContext | undefined;
  let saved = false;
  const memory = createMemoryStore();
  const f = fixture({ adapter: { operationTimeoutMs: 60 }, core: {
    clients: { async findClient(_id, _context, scope) { operation = scope; entered.resolve(); return lookup.promise; } },
    store: { ...memory, async saveAccessToken(record) { saved = true; await memory.saveAccessToken(record); } } as RefreshTokenStore,
  } });
  try {
    await f.native.start();
    const outgoing = httpRequest(new URL('/token', f.native.info.uri), { method: 'POST', headers: { ...FORM_HEADERS, authorization: BASIC } });
    outgoing.on('error', function ignoreDisconnect() {});
    outgoing.end('grant_type=client_credentials');
    await entered.promise;
    outgoing.destroy();
    await delay(90);
    assert.ok(operation?.signal.aborted);
    lookup.resolve(CLIENT);
    await delay(10);
    assert.equal(saved, false);
  } finally { lookup.resolve(CLIENT); await f.close(); }
});
