import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { setTimeout as delay } from 'node:timers/promises';
import {
  createAuthorizationServer, OperationTimeoutError, ShutdownTimeoutError,
} from '../src/index.ts';
import type {
  AccessTokenRecord, AccessTokenStore, ClientCredentialsServerOptions, Client, ContextValue,
  HttpResponse, OperationContext, RequestContext, TokenRequest,
} from '../src/index.ts';
import { createMemoryStore } from '../adapters/storage/memory/store.ts';

const client: Client = { id: 'context-client', type: 'confidential',
  grantTypes: ['client_credentials'], authenticationMethods: ['client_secret_basic'],
  scopes: ['read'], defaultScopes: ['read'] };
const secret = 'operation-client-secret';

function deferred<T>() {
  let resolve!: (value: T | PromiseLike<T>) => void;
  let reject!: (error: unknown) => void;
  const promise = new Promise<T>((yes, no) => { resolve = yes; reject = no; });
  return { promise, resolve, reject };
}
function request(extra: Partial<TokenRequest> = {}): TokenRequest {
  return { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded',
    authorization: 'Basic ' + Buffer.from(client.id + ':' + secret).toString('base64') },
    body: 'grant_type=client_credentials', ...extra };
}
function fixture(overrides: Partial<Omit<ClientCredentialsServerOptions, 'revocation'>> = {}) {
  const memory = createMemoryStore();
  const records: AccessTokenRecord[] = [];
  const server = createAuthorizationServer({ clients: { async findClient() { return client; } },
    async authenticateClient(_client, value) { return value === secret; },
    store: { async saveAccessToken(record, operation) {
      records.push(record); await memory.saveAccessToken(record, operation);
    }, findAccessToken: (hash, operation) => memory.findAccessToken(hash, operation) },
    resource: 'urn:context-api', clock: () => 1_700_000_000_000,
    operationTimeoutMs: 500, shutdownTimeoutMs: 500, ...overrides });
  return { server, records };
}
function failed(response: HttpResponse): void {
  assert.equal(response.status, 500);
  assert.equal(response.body.error, 'server_error');
}
async function bounded<T>(promise: Promise<T>, label = 'operation'): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    return await Promise.race([promise, new Promise<never>((_resolve, reject) => {
      timer = setTimeout(() => reject(new Error(label + ' did not settle')), 1500);
    })]);
  } finally { if (timer !== undefined) clearTimeout(timer); }
}
async function eventually(check: () => boolean): Promise<void> {
  const end = Date.now() + 1500;
  while (!check()) { assert.ok(Date.now() < end, 'Expected eventual lifecycle completion'); await delay(5); }
}

test('trusted attributes are copied deeply and reach lookup, authentication and policy without leaking into records or events', async () => {
  const entered = deferred<void>(); const release = deferred<void>();
  const seen: RequestContext[] = []; const operations: OperationContext[] = []; const events: unknown[] = [];
  const attributes = { device: { id: 'private-device', methods: ['password', 'mfa'] }, risk: 3, extra: 'private-attribute' };
  const context: RequestContext = { requestId: 'request-context', tenantId: 'tenant', attributes };
  const registered = { ...client, tenantId: 'tenant' };
  const f = fixture({
    clients: { async findClient(_id, ctx, operation) {
      seen.push(ctx); assert.ok(operation); operations.push(operation); entered.resolve(); await release.promise; return registered;
    } },
    async authenticateClient(_client, _secret, ctx, operation) {
      seen.push(ctx); assert.ok(operation); operations.push(operation); return true;
    },
    policy: { async accessTokenLifetime(input) {
      seen.push(input.context); assert.ok(input.operation); operations.push(input.operation); return 60;
    } },
    logger: { event(event) { events.push(event); } },
  });
  const issuance = f.server.token(request({ context }));
  try {
    await bounded(entered.promise);
    attributes.device.id = 'changed'; attributes.device.methods.push('changed'); attributes.risk = 99;
    release.resolve();
    const result = await bounded(issuance); assert.equal(result.status, 200);
    for (const ctx of seen) {
      assert.deepEqual(JSON.parse(JSON.stringify(ctx.attributes)), {
        device: { id: 'private-device', methods: ['password', 'mfa'] }, risk: 3, extra: 'private-attribute',
      });
      assert.ok(Object.isFrozen(ctx) && Object.isFrozen(ctx.attributes));
      const device = ctx.attributes!.device;
      assert.ok(typeof device === 'object' && device !== null && !Array.isArray(device));
      assert.ok(Object.isFrozen(device));
      assert.ok(Object.isFrozen((device as Readonly<Record<string, ContextValue>>).methods));
    }
    assert.equal(seen.length, 3);
    assert.ok(operations.every(operation => operation.signal === operations[0]!.signal));
    await delay(0);
    const serialized = JSON.stringify({ records: f.records, response: result, events });
    for (const value of ['private-device', 'private-attribute', secret]) assert.equal(serialized.includes(value), false);
    assert.ok(events.some(event => typeof event === 'object' && event !== null && 'name' in event && event.name === 'token_issued'));
  } finally { release.resolve(); await issuance; await f.server.close(); }
});

test('non-JSON or unbounded trusted attributes fail before external lookups', async () => {
  let getterCalls = 0; let lookups = 0;
  const getter: Record<string, unknown> = {};
  Object.defineProperty(getter, 'secret', { enumerable: true, get() { getterCalls++; return 'getter-secret'; } });
  const cyclic: Record<string, unknown> = {}; cyclic.self = cyclic;
  let deep: unknown = 'leaf'; for (let i = 0; i < 100; i++) deep = { nested: deep };
  const invalid: unknown[] = [{ fn() {} }, { value: new Date() }, { value: NaN }, { value: Infinity },
    { value: 1n }, getter, cyclic, { large: 'x'.repeat(2_000_000) }, deep];
  const f = fixture({ clients: { async findClient() { lookups++; return client; } } });
  try {
    for (const attributes of invalid) failed(await f.server.token(request({ context: {
      attributes: attributes as Readonly<Record<string, ContextValue>>,
    } })));
    assert.equal(lookups, 0); assert.equal(getterCalls, 0); assert.equal(f.records.length, 0);
  } finally { await f.server.close(); }
});

test('a pre-aborted request performs no initialization, lookup or save and never exposes the abort reason', async () => {
  const controller = new AbortController(); controller.abort(new Error('private-abort-reason'));
  let calls = 0; const events: unknown[] = [];
  const f = fixture({ clients: { async findClient() { calls++; return client; } },
    store: { async init() { calls++; }, async saveAccessToken() { calls++; }, async findAccessToken() { calls++; return null; } },
    logger: { event(event) { events.push(event); } } });
  try {
    const result = await bounded(f.server.token(request({ signal: controller.signal })));
    failed(result); await delay(0);
    assert.equal(calls, 0);
    assert.equal(JSON.stringify({ result, events }).includes('private-abort-reason'), false);
  } finally { await f.server.close(); }
});

test('a lookup that resolves after the deadline cannot resume issuance or save a token', async () => {
  const lookup = deferred<Client>(); const entered = deferred<void>(); let operation: OperationContext | undefined;
  let authentications = 0;
  const f = fixture({ operationTimeoutMs: 30, clients: { async findClient(_id, _context, control) {
    operation = control; entered.resolve(); return lookup.promise;
  } }, async authenticateClient() { authentications++; return true; } });
  const issuance = f.server.token(request());
  try {
    await bounded(entered.promise);
    failed(await bounded(issuance));
    assert.ok(operation?.signal.aborted);
    lookup.resolve(client); await delay(10);
    assert.equal(authentications, 0); assert.equal(f.records.length, 0);
  } finally { lookup.resolve(client); await issuance; await f.server.close(); }
});

test('a lookup rejection after timeout is handled without an unhandled rejection or unsafe error payload', async () => {
  const lookup = deferred<Client>(); const rejections: unknown[] = [];
  const listener = (reason: unknown) => { rejections.push(reason); };
  process.on('unhandledRejection', listener);
  const f = fixture({ operationTimeoutMs: 30, clients: { async findClient() { return lookup.promise; } } });
  try {
    const result = await bounded(f.server.token(request())); failed(result);
    lookup.reject(new Error('private-late-storage-secret')); await delay(20);
    assert.equal(JSON.stringify(result).includes('private-late-storage-secret'), false);
    assert.deepEqual(rejections, []); assert.equal(f.records.length, 0);
  } finally { process.removeListener('unhandledRejection', listener); await f.server.close(); }
});

test('cancelling an asynchronous policy stops issuance before the next persistence step', async () => {
  const entered = deferred<void>(); const release = deferred<void>(); const controller = new AbortController();
  let signal: AbortSignal | undefined;
  const f = fixture({ policy: { async authorizeClientCredentials(input) {
    assert.ok(input.operation); signal = input.operation.signal; entered.resolve(); await release.promise; return {};
  } } });
  const issuance = f.server.token(request({ signal: controller.signal }));
  try {
    await bounded(entered.promise); controller.abort('private-cancellation-data');
    failed(await bounded(issuance)); assert.ok(signal?.aborted);
    release.resolve(); await delay(10); assert.equal(f.records.length, 0);
  } finally { release.resolve(); await issuance; await f.server.close(); }
});

test('cancellation and attributes are isolated between simultaneous requests', async () => {
  const entered = deferred<void>(); const release = deferred<void>(); const controller = new AbortController();
  const signals = new Map<string, AbortSignal>();
  const f = fixture({ clients: { async findClient(_id, ctx, operation) {
    assert.ok(operation); signals.set(ctx.requestId!, operation.signal);
    if (ctx.requestId === 'cancelled') { entered.resolve(); await release.promise; }
    return client;
  } } });
  const cancelled = f.server.token(request({ context: { requestId: 'cancelled', attributes: { device: 'one' } }, signal: controller.signal }));
  try {
    await bounded(entered.promise);
    const valid = f.server.token(request({ context: { requestId: 'valid', attributes: { device: 'two' } } }));
    controller.abort();
    const [a, b] = await bounded(Promise.all([cancelled, valid])); failed(a); assert.equal(b.status, 200);
    assert.equal(signals.get('cancelled')!.aborted, true); assert.equal(signals.get('valid')!.aborted, false);
    release.resolve(); await delay(10); assert.equal(f.records.length, 1);
  } finally { release.resolve(); await cancelled; await f.server.close(); }
});

test('a cooperative write rolls back after cancellation and its pending outcome is awaited', async () => {
  const entered = deferred<void>(); const release = deferred<void>(); const controller = new AbortController();
  let commits = 0; let settled = false;
  const f = fixture({ store: { async saveAccessToken(_record, operation) {
    assert.ok(operation); entered.resolve(); await release.promise; operation.throwIfAborted(); commits++;
  }, async findAccessToken() { return null; } } });
  const issuance = f.server.token(request({ signal: controller.signal }));
  void issuance.then(() => { settled = true; });
  try {
    await bounded(entered.promise); controller.abort(); await delay(20);
    assert.equal(settled, false, 'A pending write outcome must not be raced');
    release.resolve(); failed(await bounded(issuance)); assert.equal(commits, 0);
  } finally { release.resolve(); await issuance; await f.server.close(); }
});

test('an uncooperative write never reports an early timeout followed by a late commit', async () => {
  const entered = deferred<void>(); const release = deferred<void>();
  let commits = 0; let settled = false; let control: OperationContext | undefined;
  const f = fixture({ operationTimeoutMs: 30, store: { async saveAccessToken(_record, operation) {
    control = operation; entered.resolve(); await release.promise; commits++;
  }, async findAccessToken() { return null; } } });
  const issuance = f.server.token(request()); void issuance.then(() => { settled = true; });
  try {
    await bounded(entered.promise); await delay(60);
    assert.equal(settled, false); assert.ok(control?.signal.aborted); assert.equal(commits, 0);
    release.resolve(); const result = await bounded(issuance);
    assert.equal(result.status, 200, 'Known committed credentials must not be replaced by a timeout');
    assert.equal(typeof result.body.access_token, 'string'); assert.equal(commits, 1);
  } finally { release.resolve(); await issuance; await f.server.close(); }
});

test('shutdown is bounded while an unknown write drains, and does not close storage prematurely', async () => {
  const entered = deferred<void>(); const release = deferred<void>(); let closes = 0;
  const f = fixture({ store: { async saveAccessToken() { entered.resolve(); await release.promise; },
    async findAccessToken() { return null; }, async close() { closes++; } } });
  const issuance = f.server.token(request());
  try {
    await bounded(entered.promise);
    await assert.rejects(bounded(f.server.close({ timeoutMs: 30 })), ShutdownTimeoutError);
    assert.equal(closes, 0); failed(await f.server.token(request()));
    release.resolve(); assert.equal((await bounded(issuance)).status, 200);
    await eventually(() => closes === 1); await bounded(f.server.close({ timeoutMs: 100 }));
    assert.equal(closes, 1);
  } finally { release.resolve(); await issuance; await f.server.close({ timeoutMs: 100 }); }
});

test('a timed-out read can be abandoned and storage closes without awaiting its late result', async () => {
  const entered = deferred<void>(); const release = deferred<void>(); let closes = 0; let saves = 0;
  const f = fixture({ operationTimeoutMs: 30, shutdownTimeoutMs: 300,
    clients: { async findClient() { entered.resolve(); await release.promise; return client; } },
    store: { async saveAccessToken() { saves++; }, async findAccessToken() { return null; }, async close() { closes++; } } });
  const issuance = f.server.token(request());
  try {
    await bounded(entered.promise); const closing = f.server.close();
    failed(await bounded(issuance)); await bounded(closing); assert.equal(closes, 1);
    release.resolve(); await delay(10); assert.equal(saves, 0);
  } finally { release.resolve(); await issuance; await f.server.close(); }
});

test('a hung initialization is reported with a bounded ready deadline and safely deferred cleanup', async () => {
  const entered = deferred<void>(); const release = deferred<void>(); let closes = 0;
  const f = fixture({ store: { async init() { entered.resolve(); await release.promise; },
    async saveAccessToken() {}, async findAccessToken() { return null; }, async close() { closes++; } } });
  const ready = f.server.ready({ timeoutMs: 30 });
  try {
    await bounded(entered.promise); await assert.rejects(bounded(ready), OperationTimeoutError);
    await assert.rejects(bounded(f.server.close({ timeoutMs: 30 })), ShutdownTimeoutError);
    assert.equal(closes, 0); release.resolve();
    await eventually(() => closes === 1); await bounded(f.server.close({ timeoutMs: 100 }));
  } finally { release.resolve(); await ready.catch(() => {}); await f.server.close({ timeoutMs: 100 }); }
});

test('per-request timeouts cannot extend the configured operation budget', async () => {
  let budget = 0;
  const f = fixture({ operationTimeoutMs: 500, clients: { async findClient(_id, _ctx, operation) {
    assert.ok(operation); budget = operation.deadlineAt - Date.now(); return client;
  } } });
  try {
    assert.equal((await f.server.token(request({ timeoutMs: 10_000 }))).status, 200);
    assert.ok(budget > 0 && budget <= 600, 'The configured cap must win over a longer request budget');
  } finally { await f.server.close(); }
});

test('Bearer lookup uses the operation deadline and serializes only a safe server error', async () => {
  const lookup = deferred<null>(); let operation: OperationContext | undefined;
  const f = fixture({ operationTimeoutMs: 30, store: { async saveAccessToken() {},
    async findAccessToken(_hash, control) { operation = control; return lookup.promise; } } });
  try {
    await assert.rejects(bounded(f.server.authenticate({ headers: { authorization: 'Bearer opaque-test-token' } })), OperationTimeoutError);
    assert.ok(operation?.signal.aborted);
    const result = f.server.resourceError(new OperationTimeoutError()); failed(result);
    assert.equal(JSON.stringify(result).includes('opaque-test-token'), false);
    lookup.resolve(null); await delay(10);
  } finally { lookup.resolve(null); await f.server.close(); }
});

test('cancelling authorization policy cannot create a transaction after its late result', async () => {
  const memory = createMemoryStore(); const entered = deferred<void>(); const release = deferred<void>();
  const controller = new AbortController(); let transactions = 0;
  const store = { ...memory, async saveAuthorizationTransaction(
    record: Parameters<typeof memory.saveAuthorizationTransaction>[0], operation?: OperationContext,
  ) { transactions++; await memory.saveAuthorizationTransaction(record, operation); } };
  const registered: Client = { ...client, type: 'public', grantTypes: ['authorization_code'],
    authenticationMethods: ['none'], redirectUris: ['https://client.example/cb'] };
  const server = createAuthorizationServer({ authorization: {}, store, resource: 'urn:context-api',
    clients: { async findClient() { return registered; } }, async authenticateClient() { return false; },
    policy: { async authorizeAuthorizationCode(input) {
      assert.ok(input.operation); entered.resolve(); await release.promise; return {};
    } } });
  const authorization = server.authorize({ signal: controller.signal,
    identity: { subjectId: 'user', sessionId: 'private-browser-session' },
    query: new URLSearchParams({ response_type: 'code', client_id: client.id,
      redirect_uri: 'https://client.example/cb', state: 'state', code_challenge_method: 'S256',
      code_challenge: createHash('sha256').update('v'.repeat(43)).digest('base64url') }).toString() });
  try {
    await bounded(entered.promise); controller.abort(new Error('private-policy-abort'));
    const result = await bounded(authorization);
    assert.ok(!('kind' in result));
    if (result.status === 302) {
      const callback = new URL(result.headers.Location!);
      assert.equal(callback.origin + callback.pathname, 'https://client.example/cb');
      assert.equal(callback.searchParams.get('error'), 'server_error');
      assert.equal(callback.searchParams.get('code'), null);
    } else failed(result);
    assert.equal(JSON.stringify(result).includes('private-policy-abort'), false);
    release.resolve(); await delay(10); assert.equal(transactions, 0);
  } finally { release.resolve(); await authorization; await server.close(); }
});

test('operation bindings support frozen store objects and private-field class getters', async () => {
  class PrivateStore implements AccessTokenStore {
    #records = new Map<string, AccessTokenRecord>();
    get saveAccessToken(): AccessTokenStore['saveAccessToken'] { return this.#save; }
    get findAccessToken(): AccessTokenStore['findAccessToken'] { return this.#find; }
    async #save(record: AccessTokenRecord, operation?: OperationContext) {
      operation?.throwIfAborted(); this.#records.set(record.tokenHash, record);
    }
    async #find(tokenHash: string, operation?: OperationContext) {
      operation?.throwIfAborted(); return this.#records.get(tokenHash) ?? null;
    }
  }
  for (const store of [Object.freeze(createMemoryStore()), Object.freeze(new PrivateStore())]) {
    const f = fixture({ store });
    try {
      const result = await f.server.token(request()); assert.equal(result.status, 200);
      const auth = await f.server.authenticate({ headers: { authorization: 'Bearer ' + result.body.access_token } });
      assert.equal(auth.clientId, client.id);
    } finally { await f.server.close(); }
  }
});
