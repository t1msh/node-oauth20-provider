import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import type { Server } from 'node:http';
import test from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import express from 'express';
import { createAuthorizationServer } from '../../../src/index.ts';
import type { AccessTokenRecord, AccessTokenStore, Client, OperationContext } from '../../../src/index.ts';
import { createExpressMiddleware } from './index.ts';
import type { AuthorizationMiddlewareOptions, ExpressMiddlewareOptions } from './index.ts';
import { createMemoryStore } from '../../storage/memory/store.ts';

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
      timer = setTimeout(() => reject(new Error('HTTP operation test timed out')), 2000);
    })]);
  } finally { clearTimeout(timer); }
}
const client: Client = { id: 'client', type: 'confidential', scopes: ['read'],
  grantTypes: ['client_credentials', 'authorization_code'], authenticationMethods: ['client_secret_basic'],
  redirectUris: ['https://client.example/cb'] };
const requestHeaders = { authorization: 'Basic ' + Buffer.from('client:secret').toString('base64'),
  'content-type': 'application/x-www-form-urlencoded' };

async function fixture(settings: {
  adapter?: ExpressMiddlewareOptions;
  policy?: string;
  save?: AccessTokenStore['saveAccessToken'];
  getIdentity?: AuthorizationMiddlewareOptions['getIdentity'];
  renderConsent?: AuthorizationMiddlewareOptions['renderConsent'];
  ignoreCommitCancellation?: boolean;
} = {}) {
  const memory = createMemoryStore();
  const saved: AccessTokenRecord[] = [];
  let lookups = 0;
  const server = createAuthorizationServer({
    resource: 'urn:express-operations', authorization: {},
    store: { ...memory, async saveAccessToken(record, operation) {
      if (settings.save) await settings.save(record, operation);
      await memory.saveAccessToken(record, settings.ignoreCommitCancellation ? undefined : operation);
      saved.push(record);
    } },
    clients: { async findClient() { lookups++; return client; } },
    async authenticateClient() { return true; },
  });
  await server.ready();
  const app = express();
  const { policy } = settings;
  if (policy) app.use(function hostPolicy(_request, response, next) {
    response.set('Content-Security-Policy', policy);
    next();
  });
  const oauth = createExpressMiddleware(server, { operationTimeoutMs: 30, ...settings.adapter });
  app.post('/token', oauth.token);
  app.get('/authorize', oauth.authorization({
    getIdentity: settings.getIdentity ?? (() => ({ subjectId: 'user', sessionId: 'session' })),
    renderConsent: settings.renderConsent ?? ((_challenge, _request, response) => { response.send('consent'); }),
  }));
  const listener = await new Promise<Server>((resolve, reject) => {
    const candidate = app.listen(0, '127.0.0.1', error => error ? reject(error) : resolve(candidate));
    candidate.once('error', reject);
  });
  const address = listener.address();
  assert.ok(address && typeof address !== 'string');
  const base = `http://127.0.0.1:${address.port}`;
  return { base, saved, get lookups() { return lookups; },
    issue(extraHeaders: Record<string, string> = {}) {
      return fetch(base + '/token', { method: 'POST', headers: { ...requestHeaders, ...extraHeaders },
        body: 'grant_type=client_credentials' });
    },
    async close() {
      await new Promise<void>((resolve, reject) => listener.close(error => error ? reject(error) : resolve()));
      await server.close();
    },
  };
}
function query(): string {
  return new URLSearchParams({ response_type: 'code', client_id: client.id, redirect_uri: client.redirectUris![0]!,
    code_challenge_method: 'S256', code_challenge: createHash('sha256').update('v'.repeat(43)).digest('base64url'),
  }).toString();
}
function assertDisconnectCancellation(reason: unknown): void {
  assert.ok(reason instanceof Error);
  if (process.versions.bun) {
    // Bun 1.3.10's node:http server does not notify these disconnects through
    // public events. Its adapter deadline remains the required safe fallback.
    assert.match(reason.name, /^Operation(?:Cancelled|Timeout)Error$/);
  } else assert.equal(reason.name, 'OperationCancelledError');
}

test('Express preserves the consent CSP set by earlier middleware', async () => {
  const policy = "form-action 'self'; frame-ancestors 'none'";
  const app = await fixture({ policy, adapter: { operationTimeoutMs: 2000 } });
  try {
    const consent = await fetch(app.base + '/authorize?' + query());
    assert.equal(consent.status, 200);
    assert.equal(consent.headers.get('content-security-policy'), policy);
    assert.equal(consent.headers.get('cache-control'), 'no-store');
    assert.equal(consent.headers.get('referrer-policy'), 'no-referrer');
    await consent.text();
  } finally { await app.close(); }
});

test('Express bounds a hung context hook and never starts core persistence after its late result', async () => {
  const late = deferred<{ requestId: string }>();
  let operation: OperationContext | undefined;
  const app = await fixture({ adapter: { getContext(_request, scope) { operation = scope; return late.promise; } } });
  try {
    const response = await within(app.issue());
    assert.equal(response.status, 500);
    assert.equal((await response.json() as { error: string }).error, 'server_error');
    assert.ok(operation?.signal.aborted);
    late.resolve({ requestId: 'late-secret' });
    await delay(15);
    assert.equal(app.lookups, 0);
    assert.equal(app.saved.length, 0);
  } finally { await app.close(); }
});

test('Express bounds the authenticated identity hook before beginning authorization', async () => {
  let scope: OperationContext | undefined;
  const app = await fixture({ getIdentity(_request, operation) {
    scope = operation;
    return new Promise(() => {});
  } });
  try {
    const response = await within(fetch(app.base + '/authorize?' + query()));
    assert.equal(response.status, 500);
    const body = await response.text();
    assert.ok(body.includes('server_error'));
    assert.ok(scope?.signal.aborted);
    assert.equal(app.lookups, 0);
  } finally { await app.close(); }
});

test('client disconnect or the runtime deadline cancels a host hook without a later core call', async () => {
  const entered = deferred<void>(); const aborted = deferred<unknown>(); const late = deferred<{ requestId: string }>();
  const app = await fixture({ adapter: { operationTimeoutMs: 120, getContext(_request, operation) {
    assert.ok(operation);
    operation.signal.addEventListener('abort', () => {
      aborted.resolve(operation.signal.reason);
    }, { once: true });
    entered.resolve(); return late.promise;
  } } });
  try {
    const controller = new AbortController();
    const pending = fetch(app.base + '/token', { method: 'POST', headers: requestHeaders,
      body: 'grant_type=client_credentials', signal: controller.signal });
    void pending.catch(() => {});
    await within(entered.promise);
    controller.abort();
    await assert.rejects(pending);
    assertDisconnectCancellation(await within(aborted.promise));
    late.resolve({ requestId: 'discarded' });
    await delay(15);
    assert.equal(app.lookups, 0);
    assert.equal(app.saved.length, 0);
  } finally { await app.close(); }
});

test('Express waits for a cooperative writer to roll back before returning a timeout error', async () => {
  let finished = false;
  let scope: OperationContext | undefined;
  const app = await fixture({ save: async (_record, operation) => {
    assert.ok(operation); scope = operation;
    try { await delay(60); operation.throwIfAborted(); } finally { finished = true; }
  } });
  try {
    const response = await within(app.issue());
    assert.equal(response.status, 500);
    assert.equal(finished, true);
    assert.ok(scope?.signal.aborted);
    assert.equal(app.saved.length, 0);
    await response.arrayBuffer();
  } finally { await app.close(); }
});

test('Express does not return an early timeout while an uncooperative commit has unknown outcome', async () => {
  const entered = deferred<void>(); const finish = deferred<void>();
  let operation: OperationContext | undefined;
  const app = await fixture({ adapter: { operationTimeoutMs: 100 }, ignoreCommitCancellation: true, save: async (_record, scope) => {
    operation = scope; entered.resolve(); await finish.promise;
    // Deliberately ignore cancellation to model an adapter with unknown commit outcome.
  } });
  try {
    let responded = false;
    const pending = app.issue().then(response => { responded = true; return response; });
    await within(entered.promise);
    await delay(130);
    assert.ok(operation?.signal.aborted);
    assert.equal(responded, false);
    finish.resolve();
    const response = await within(pending);
    assert.equal(response.status, 200);
    await response.arrayBuffer();
    assert.equal(app.saved.length, 1);
  } finally { finish.resolve(); await app.close(); }
});

test('disconnect or the runtime deadline reaches a cooperative storage operation before commit', async () => {
  const entered = deferred<void>(); const aborted = deferred<unknown>(); const finish = deferred<void>();
  const app = await fixture({ adapter: { operationTimeoutMs: 120 }, save: async (_record, operation) => {
    assert.ok(operation); operation.signal.addEventListener('abort', () => {
      aborted.resolve(operation.signal.reason);
    }, { once: true });
    entered.resolve(); await finish.promise; operation.throwIfAborted();
  } });
  try {
    const controller = new AbortController();
    const pending = fetch(app.base + '/token', { method: 'POST', headers: requestHeaders,
      body: 'grant_type=client_credentials', signal: controller.signal });
    void pending.catch(() => {});
    await within(entered.promise); controller.abort();
    await assert.rejects(pending);
    assertDisconnectCancellation(await within(aborted.promise)); finish.resolve();
    await delay(15);
    assert.equal(app.saved.length, 0);
  } finally { finish.resolve(); await app.close(); }
});

test('parallel Express requests own independent cancellation scopes', async () => {
  const scopes: OperationContext[] = [];
  const app = await fixture({ adapter: { getContext(request, operation) {
    assert.ok(operation); scopes.push(operation);
    return request.headers['x-hang'] === 'yes' ? new Promise(() => {}) : {};
  } } });
  try {
    const [timedOut, successful] = await Promise.all([app.issue({ 'x-hang': 'yes' }), app.issue()]);
    assert.equal(timedOut.status, 500); assert.equal(successful.status, 200);
    await timedOut.arrayBuffer(); await successful.arrayBuffer();
    assert.equal(scopes.length, 2);
    assert.equal(scopes.filter(scope => scope.signal.aborted).length, 1);
    assert.equal(app.saved.length, 1);
  } finally { await app.close(); }
});

test('consent rendering is a cooperative write barrier rather than a raced response', async () => {
  const entered = deferred<void>(); const finish = deferred<void>();
  let operation: OperationContext | undefined;
  const app = await fixture({ adapter: { operationTimeoutMs: 100 }, async renderConsent(_challenge, _request, response, scope) {
    operation = scope; entered.resolve(); await finish.promise;
    response.send('known rendering outcome');
  } });
  try {
    let responded = false;
    const pending = fetch(app.base + '/authorize?' + query()).then(response => { responded = true; return response; });
    await within(entered.promise); await delay(130);
    assert.ok(operation?.signal.aborted); assert.equal(responded, false);
    finish.resolve();
    const response = await within(pending);
    assert.equal(response.status, 200); assert.equal(await response.text(), 'known rendering outcome');
  } finally { finish.resolve(); await app.close(); }
});

test('Express validates adapter operation timeouts at configuration time', async () => {
  const server = createAuthorizationServer({ store: createMemoryStore(), resource: 'urn:test',
    clients: { async findClient() { return null; } }, async authenticateClient() { return false; } });
  try {
    for (const timeout of [0, -1, 0.5, Number.NaN, Number.POSITIVE_INFINITY]) {
      assert.throws(() => createExpressMiddleware(server, { operationTimeoutMs: timeout }), TypeError);
    }
  } finally { await server.close(); }
});
