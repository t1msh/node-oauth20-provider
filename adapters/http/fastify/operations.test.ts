import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import test from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import Fastify from 'fastify';
import { createAuthorizationServer } from '../../../src/index.ts';
import type { AccessTokenRecord, AccessTokenStore, Client, OperationContext } from '../../../src/index.ts';
import { createMemoryStore } from '../../storage/memory/store.ts';
import { createFastifyAdapter } from './index.ts';
import type { FastifyAdapterOptions } from './index.ts';

function deferred<T>() {
  let resolve!: (value: T | PromiseLike<T>) => void;
  let reject!: (error: unknown) => void;
  const promise = new Promise<T>((yes, no) => { resolve = yes; reject = no; });
  return { promise, resolve, reject };
}

async function within<T>(promise: Promise<T>): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    return await Promise.race([promise, new Promise<never>((_resolve, reject) => {
      timer = setTimeout(() => reject(new Error('Fastify operation test timed out')), 2000);
    })]);
  } finally { clearTimeout(timer); }
}

const client: Client = { id: 'client', type: 'confidential', scopes: ['read'],
  grantTypes: ['client_credentials', 'authorization_code'], authenticationMethods: ['client_secret_basic'],
  redirectUris: ['https://client.example/callback'] };
const headers = { authorization: 'Basic ' + Buffer.from('client:secret').toString('base64'),
  'content-type': 'application/x-www-form-urlencoded' };
const tokenBody = 'grant_type=client_credentials';

interface FixtureSettings {
  readonly adapter?: FastifyAdapterOptions;
  readonly save?: AccessTokenStore['saveAccessToken'];
  readonly ignoreCommitCancellation?: boolean;
}

async function fixture(settings: FixtureSettings = {}) {
  const memory = createMemoryStore();
  const saved: AccessTokenRecord[] = [];
  let lookups = 0;
  const provider = createAuthorizationServer({ resource: 'urn:fastify:operations', authorization: {},
    store: { ...memory, async saveAccessToken(record, operation) {
      if (settings.save) await settings.save(record, operation);
      await memory.saveAccessToken(record, settings.ignoreCommitCancellation ? undefined : operation);
      saved.push(record);
    } },
    clients: { async findClient() { lookups++; return client; } },
    async authenticateClient() { return true; },
  });
  const app = Fastify();
  const oauth = createFastifyAdapter(provider, { operationTimeoutMs: 30,
    authorization: {
      getIdentity() { return { subjectId: 'alice', sessionId: 'trusted-session' }; },
      renderConsent(_challenge, _request, reply) { reply.send('consent'); },
    }, ...settings.adapter,
  });
  await app.register(oauth.plugin, { prefix: '/oauth' });
  await app.ready();
  return { app, saved, get lookups() { return lookups; },
    issue(extraHeaders: Record<string, string> = {}) {
      return app.inject({ method: 'POST', url: '/oauth/token', headers: { ...headers, ...extraHeaders }, payload: tokenBody });
    },
    async close() { await app.close(); await provider.close(); },
  };
}

function authorizationQuery(): string {
  return new URLSearchParams({ response_type: 'code', client_id: client.id, redirect_uri: client.redirectUris![0]!,
    code_challenge_method: 'S256', code_challenge: createHash('sha256').update('v'.repeat(43)).digest('base64url') }).toString();
}

test('Fastify bounds a hung context hook and discards a late result without entering core', async () => {
  const late = deferred<{ requestId: string }>();
  let operation: OperationContext | undefined;
  const f = await fixture({ adapter: { getContext(_request, scope) { operation = scope; return late.promise; } } });
  try {
    const response = await within(f.issue());
    assert.equal(response.statusCode, 500);
    assert.equal(response.json().error, 'server_error');
    assert.ok(operation?.signal.aborted);
    late.resolve({ requestId: 'late-sensitive-context' });
    await delay(15);
    assert.equal(f.lookups, 0);
    assert.equal(f.saved.length, 0);
    assert.equal(response.body.includes('late-sensitive-context'), false);
  } finally { late.resolve({ requestId: 'discarded' }); await f.close(); }
});

test('Fastify bounds the host identity hook before authorization and sanitizes host hook errors', async () => {
  let operation: OperationContext | undefined;
  const f = await fixture({ adapter: { authorization: {
    getIdentity(_request, scope) { operation = scope; return new Promise(() => {}); },
    renderConsent() { assert.fail('A hung identity must not render consent'); },
  } } });
  try {
    const response = await within(f.app.inject('/oauth/authorize?' + authorizationQuery()));
    assert.equal(response.statusCode, 500);
    assert.ok(operation?.signal.aborted);
    assert.equal(f.lookups, 0);
  } finally { await f.close(); }
  const failed = await fixture({ adapter: { getContext() { throw new Error('database-password-sensitive'); } } });
  try {
    const response = await failed.issue();
    assert.equal(response.statusCode, 500);
    assert.equal(response.body.includes('database-password-sensitive'), false);
    assert.equal(failed.lookups, 0);
  } finally { await failed.close(); }
});

test('Fastify isolates request budgets across concurrent hooks', async () => {
  const scopes: OperationContext[] = [];
  const f = await fixture({ adapter: { getContext(request, operation) {
    assert.ok(operation); scopes.push(operation);
    return request.headers['x-hang'] === 'yes' ? new Promise(() => {}) : {};
  } } });
  try {
    const [hung, healthy] = await Promise.all([f.issue({ 'x-hang': 'yes' }), f.issue()]);
    assert.equal(hung.statusCode, 500);
    assert.equal(healthy.statusCode, 200);
    assert.equal(scopes.length, 2);
    assert.equal(scopes.filter(scope => scope.signal.aborted).length, 1);
    assert.equal(f.saved.length, 1);
  } finally { await f.close(); }
});

test('Fastify waits for a cooperative storage rollback before replying with a timeout error', async () => {
  let finished = false;
  let operation: OperationContext | undefined;
  const f = await fixture({ async save(_record, scope) {
    assert.ok(scope); operation = scope;
    try { await delay(65); scope.throwIfAborted(); } finally { finished = true; }
  } });
  try {
    const response = await within(f.issue());
    assert.equal(response.statusCode, 500);
    assert.equal(finished, true);
    assert.ok(operation?.signal.aborted);
    assert.equal(f.saved.length, 0);
  } finally { await f.close(); }
});

test('Fastify does not return an early timeout while an uncooperative commit outcome remains unknown', async () => {
  const entered = deferred<void>();
  const finish = deferred<void>();
  let operation: OperationContext | undefined;
  const f = await fixture({ ignoreCommitCancellation: true, async save(_record, scope) {
    operation = scope; entered.resolve(); await finish.promise;
  } });
  try {
    let responded = false;
    const pending = f.issue().then(response => { responded = true; return response; });
    await within(entered.promise);
    await delay(65);
    assert.ok(operation?.signal.aborted);
    assert.equal(responded, false);
    finish.resolve();
    const response = await within(pending);
    assert.equal(response.statusCode, 200, response.body);
    assert.equal(f.saved.length, 1);
  } finally { finish.resolve(); await f.close(); }
});

test('Fastify awaits the known outcome of consent rendering rather than racing its writes', async () => {
  const entered = deferred<void>();
  const finish = deferred<void>();
  let operation: OperationContext | undefined;
  const f = await fixture({ adapter: { authorization: {
    getIdentity() { return { subjectId: 'alice', sessionId: 'session' }; },
    async renderConsent(_challenge, _request, reply, scope) {
      operation = scope; entered.resolve(); await finish.promise; reply.send('known render outcome');
    },
  } } });
  try {
    let responded = false;
    const pending = f.app.inject('/oauth/authorize?' + authorizationQuery()).then(response => { responded = true; return response; });
    await within(entered.promise); await delay(65);
    assert.ok(operation?.signal.aborted);
    assert.equal(responded, false);
    finish.resolve();
    const response = await within(pending);
    assert.equal(response.statusCode, 200);
    assert.equal(response.body, 'known render outcome');
  } finally { finish.resolve(); await f.close(); }
});

test('sending consent before its promise settles keeps the rendering operation deadline alive', async () => {
  const finish = deferred<void>();
  const settled = deferred<void>();
  let operation: OperationContext | undefined;
  const f = await fixture({ adapter: { authorization: {
    getIdentity() { return { subjectId: 'alice', sessionId: 'session' }; },
    async renderConsent(_challenge, _request, reply, scope) {
      operation = scope; reply.send('rendered');
      try { await finish.promise; } finally { settled.resolve(); }
    },
  } } });
  try {
    const response = await within(f.app.inject('/oauth/authorize?' + authorizationQuery()));
    assert.equal(response.body, 'rendered');
    await delay(65);
    assert.ok(operation?.signal.aborted);
    finish.resolve(); await within(settled.promise);
  } finally { finish.resolve(); await f.close(); }
});

function assertDisconnected(reason: unknown): void {
  assert.ok(reason instanceof Error);
  // Bun can omit node:http disconnect events; the deadline is its cooperative fallback.
  assert.match(reason.name, process.versions.bun ? /^Operation(?:Cancelled|Timeout)Error$/ : /^OperationCancelledError$/);
}

test('Fastify real HTTP disconnect cancels a host read and never resumes core after its late result', async () => {
  const entered = deferred<void>(); const aborted = deferred<unknown>(); const late = deferred<{ requestId: string }>();
  const f = await fixture({ adapter: { operationTimeoutMs: 120, getContext(_request, operation) {
    assert.ok(operation);
    operation.signal.addEventListener('abort', () => aborted.resolve(operation.signal.reason), { once: true });
    entered.resolve(); return late.promise;
  } } });
  try {
    const base = await f.app.listen({ host: '127.0.0.1', port: 0 });
    const controller = new AbortController();
    const pending = fetch(base + '/oauth/token', { method: 'POST', headers, body: tokenBody, signal: controller.signal });
    void pending.catch(() => {});
    await within(entered.promise); controller.abort();
    await assert.rejects(pending);
    assertDisconnected(await within(aborted.promise));
    late.resolve({ requestId: 'discarded' }); await delay(15);
    assert.equal(f.lookups, 0);
    assert.equal(f.saved.length, 0);
  } finally { late.resolve({ requestId: 'discarded' }); await f.close(); }
});

test('Fastify real HTTP disconnect reaches cooperative storage before commit', async () => {
  const entered = deferred<void>(); const aborted = deferred<unknown>(); const finish = deferred<void>();
  const f = await fixture({ adapter: { operationTimeoutMs: 120 }, async save(_record, operation) {
    assert.ok(operation);
    operation.signal.addEventListener('abort', () => aborted.resolve(operation.signal.reason), { once: true });
    entered.resolve(); await finish.promise; operation.throwIfAborted();
  } });
  try {
    const base = await f.app.listen({ host: '127.0.0.1', port: 0 });
    const controller = new AbortController();
    const pending = fetch(base + '/oauth/token', { method: 'POST', headers, body: tokenBody, signal: controller.signal });
    void pending.catch(() => {});
    await within(entered.promise); controller.abort();
    await assert.rejects(pending);
    assertDisconnected(await within(aborted.promise));
    finish.resolve(); await delay(15);
    assert.equal(f.saved.length, 0);
  } finally { finish.resolve(); await f.close(); }
});

test('Fastify validates adapter operation timeouts and literal route paths at configuration time', () => {
  const provider = createAuthorizationServer({ store: createMemoryStore(), resource: 'urn:fastify:operations',
    clients: { async findClient() { return null; } }, async authenticateClient() { return false; } });
  for (const operationTimeoutMs of [0, -1, 0.5, NaN, Infinity]) {
    assert.throws(() => createFastifyAdapter(provider, { operationTimeoutMs }), TypeError);
  }
  for (const tokenPath of ['token', '/token?query', '/:parameter', '/token*']) {
    assert.throws(() => createFastifyAdapter(provider, { tokenPath }), TypeError);
  }
});
