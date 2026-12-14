import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { setTimeout as delay } from 'node:timers/promises';
import { createAuthorizationServer } from '../src/index.ts';
import type {
  AuditEvent, AuthorizationServer, RefreshTokenServerOptions, Client, ConsentChallenge,
  RequestContext, ServerLogger, TelemetryFailure, TokenRequest,
} from '../src/index.ts';
import { createMemoryStore } from '../adapters/storage/memory/store.ts';

const secret = 'private-audit-client-secret';
const attribute = 'private-audit-context-data';
const verifier = 'audit-private-verifier-'.repeat(3);
const redirectUri = 'https://client.example/audit-callback';
const identity = { subjectId: 'audit-user', sessionId: 'private-audit-browser-session' };
const ctx: RequestContext = { requestId: 'audit-request', attributes: { confidential: attribute } };
const service: Client = { id: 'service', type: 'confidential',
  grantTypes: ['client_credentials'], authenticationMethods: ['client_secret_basic'],
  scopes: ['read'], defaultScopes: ['read'] };
const browser: Client = { ...service, id: 'browser', type: 'public',
  grantTypes: ['authorization_code', 'refresh_token'], authenticationMethods: ['none'],
  redirectUris: [redirectUri] };

function request(fields: Record<string, string>, authorization?: string): TokenRequest {
  return { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded',
    ...(authorization === undefined ? {} : { authorization }) },
    body: new URLSearchParams(fields).toString(), context: ctx };
}
function credentialsRequest(value = secret): TokenRequest {
  return request({ grant_type: 'client_credentials' }, 'Basic ' + Buffer.from('service:' + value).toString('base64'));
}
function fixture(overrides: Partial<RefreshTokenServerOptions> = {}) {
  const store = createMemoryStore(); const events: AuditEvent[] = [];
  const server = createAuthorizationServer({
    store, resource: 'urn:audit-api', authorization: {}, refresh: {},
    clock: () => 1_700_000_000_000,
    clients: { async findClient(id) { return id === service.id ? service : id === browser.id ? browser : null; } },
    async authenticateClient(_client, candidate) { return candidate === secret; },
    logger: { event(event) { events.push(event); } }, ...overrides,
  });
  return { server, store, events };
}
async function flushed(): Promise<void> { await delay(0); }
async function eventually(check: () => boolean): Promise<void> {
  const deadline = Date.now() + 1500;
  while (!check()) { assert.ok(Date.now() < deadline, 'Expected telemetry callback'); await delay(5); }
}
function safe(events: readonly AuditEvent[], additional: readonly string[] = []): void {
  const text = JSON.stringify(events);
  for (const value of [secret, attribute, verifier, identity.sessionId, ...additional]) {
    assert.equal(text.includes(value), false, 'Telemetry must exclude private values');
  }
  for (const event of events) {
    assert.ok(Object.isFrozen(event));
    assert.ok(Number.isSafeInteger(event.timestamp));
    if (event.durationMs !== undefined) assert.ok(Number.isFinite(event.durationMs) && event.durationMs >= 0);
    for (const key of ['attributes', 'context', 'body', 'headers', 'error', 'cause', 'stack', 'message', 'signal']) {
      assert.equal(key in event, false, 'Unexpected telemetry field: ' + key);
    }
  }
}
async function challenge(server: AuthorizationServer): Promise<ConsentChallenge> {
  const result = await server.authorize({ identity, context: ctx, query: new URLSearchParams({
    response_type: 'code', client_id: browser.id, redirect_uri: redirectUri, scope: 'read',
    state: 'private-audit-state', code_challenge_method: 'S256',
    code_challenge: createHash('sha256').update(verifier).digest('base64url'),
  }).toString() });
  assert.ok('kind' in result && result.kind === 'consent');
  return result;
}
async function issue(server: AuthorizationServer) {
  const consent = await challenge(server);
  const approved = await server.decide({ identity, context: ctx, body: new URLSearchParams({
    transaction_id: consent.transactionId, csrf_token: consent.csrfToken, decision: 'approve',
  }).toString() });
  assert.equal(approved.status, 302);
  const code = new URL(approved.headers.Location!).searchParams.get('code'); assert.ok(code);
  const input = request({ grant_type: 'authorization_code', client_id: browser.id,
    redirect_uri: redirectUri, code_verifier: verifier, code });
  const result = await server.token(input);
  assert.equal(result.status, 200);
  const access = result.body.access_token; const refresh = result.body.refresh_token;
  assert.ok(typeof access === 'string' && typeof refresh === 'string');
  const auth = await server.authenticate({ headers: { authorization: 'Bearer ' + access }, context: ctx });
  return { input, access, refresh, grantId: auth.grantId,
    privateValues: [code, consent.csrfToken, consent.transactionId, 'private-audit-state', access, refresh] };
}

test('client and bearer denials emit sanitized token_rejected reasons and durations', async () => {
  const f = fixture();
  try {
    assert.equal((await f.server.token(credentialsRequest('private-invalid-client-secret'))).status, 401);
    await assert.rejects(f.server.authenticate({ headers: { authorization: 'Bearer private-invalid-access-token' }, context: ctx }));
    await flushed();
    for (const reason of ['invalid_client', 'invalid_token']) {
      const event = f.events.find(event => event.name === 'token_rejected' && event.reason === reason);
      assert.ok(event); assert.equal(event.requestId, ctx.requestId); assert.equal(typeof event.durationMs, 'number');
    }
    safe(f.events, ['private-invalid-client-secret', 'private-invalid-access-token']);
  } finally { await f.server.close(); }
});

test('denied consent emits authorization_denied without transaction, CSRF or redirect state payloads', async () => {
  const f = fixture();
  try {
    const consent = await challenge(f.server);
    const denied = await f.server.decide({ identity, context: ctx, body: new URLSearchParams({
      transaction_id: consent.transactionId, csrf_token: consent.csrfToken, decision: 'deny',
    }).toString() });
    assert.equal(new URL(denied.headers.Location!).searchParams.get('error'), 'access_denied');
    await flushed();
    const event = f.events.find(event => event.name === 'authorization_denied' && event.reason === 'access_denied');
    assert.ok(event); assert.equal(event.operation, 'decide'); assert.equal(typeof event.durationMs, 'number');
    assert.equal(f.events.some(event => event.name === 'token_issued'), false);
    safe(f.events, [consent.transactionId, consent.csrfToken, 'private-audit-state']);
  } finally { await f.server.close(); }
});

test('storage failures emit a static storage_error and never serialize Error, cause or request attributes', async () => {
  const privateError = new Error('private-database-error', { cause: new Error('private-database-cause') });
  const memory = createMemoryStore();
  const f = fixture({ store: { ...memory,
    async saveAccessToken() { throw privateError; }, async findAccessToken() { throw privateError; },
  } });
  try {
    const failed = await f.server.token(credentialsRequest()); assert.equal(failed.status, 500);
    await assert.rejects(f.server.authenticate({ headers: { authorization: 'Bearer private-storage-lookup-token' }, context: ctx }));
    await flushed();
    for (const operation of ['token', 'authenticate']) {
      const event = f.events.find(event => event.name === 'storage_failed' && event.operation === operation);
      assert.ok(event); assert.equal(event.reason, 'storage_error'); assert.equal(typeof event.durationMs, 'number');
    }
    assert.ok(f.events.some(event => event.name === 'token_rejected'));
    safe(f.events, [privateError.message, 'private-database-cause', 'private-storage-lookup-token']);
    assert.equal(JSON.stringify(failed).includes(privateError.message), false);
  } finally { await f.server.close(); }
});

test('valid refresh replay emits reuse and grant revocation for the known family without credentials', async () => {
  const f = fixture();
  try {
    const first = await issue(f.server);
    const input = request({ grant_type: 'refresh_token', client_id: browser.id, refresh_token: first.refresh });
    const rotated = await f.server.token(input); assert.equal(rotated.status, 200);
    const rejected = await f.server.token(input); assert.equal(rejected.body.error, 'invalid_grant');
    await flushed();
    for (const name of ['refresh_reuse_detected', 'grant_revoked']) {
      const event = f.events.find(event => event.name === name && event.grantId === first.grantId);
      assert.ok(event); assert.equal(event.clientId, browser.id); assert.equal(typeof event.durationMs, 'number');
      if (name === 'grant_revoked') assert.equal(event.reason, 'refresh_reuse');
    }
    safe(f.events, [...first.privateValues, String(rotated.body.access_token), String(rotated.body.refresh_token)]);
    await assert.rejects(f.server.authenticate({ headers: { authorization: 'Bearer ' + rotated.body.access_token }, context: ctx }));
  } finally { await f.server.close(); }
});

test('valid code replay emits code reuse and revocation only after the store detects the linked family', async () => {
  const f = fixture();
  try {
    const first = await issue(f.server);
    const replayed = await f.server.token(first.input); assert.equal(replayed.body.error, 'invalid_grant');
    await flushed();
    for (const name of ['authorization_code_reuse_detected', 'grant_revoked']) {
      const event = f.events.find(event => event.name === name && event.grantId === first.grantId);
      assert.ok(event); assert.equal(event.clientId, browser.id); assert.equal(typeof event.durationMs, 'number');
      if (name === 'grant_revoked') assert.equal(event.reason, 'authorization_code_reuse');
    }
    safe(f.events, first.privateValues);
  } finally { await f.server.close(); }
});

test('successful Client Credentials emits exactly one post-persistence token_issued event', async () => {
  const events: AuditEvent[] = []; let committed = false;
  const memory = createMemoryStore();
  const f = fixture({ store: { ...memory, async saveAccessToken() { committed = true; }, async findAccessToken() { return null; } },
    logger: { event(event) { assert.equal(committed, true); events.push(event); } } });
  try {
    const issued = await f.server.token(credentialsRequest()); assert.equal(issued.status, 200);
    await flushed(); assert.equal(events.length, 1); assert.equal(events[0]!.name, 'token_issued');
    assert.equal(events[0]!.grantType, 'client_credentials'); assert.equal(typeof events[0]!.durationMs, 'number');
    safe(events, [String(issued.body.access_token)]);
  } finally { await f.server.close(); }
});

test('throwing, rejected or hung telemetry and failing onError never change a committed token or shutdown', async () => {
  const failures: TelemetryFailure[] = []; let eventCount = 0;
  const callbacks: ServerLogger['event'][] = [
    () => { throw new Error('private-sync-telemetry-error'); },
    async () => { throw new Error('private-async-telemetry-error'); },
    () => new Promise<void>(() => {}),
  ];
  const errorCallbacks: NonNullable<ServerLogger['onError']>[] = [
    () => { throw new Error('private-handler-error'); },
    async () => { throw new Error('private-async-handler-error'); },
    () => new Promise<void>(() => {}),
  ];
  for (const [index, callback] of callbacks.entries()) {
    const f = fixture({ logger: { timeoutMs: 20,
      event(event) { eventCount++; assert.equal(event.name, 'token_issued'); return callback(event); },
      onError(failure) { failures.push(failure); return errorCallbacks[index]!(failure); },
    } });
    try {
      const result = await f.server.token(credentialsRequest()); assert.equal(result.status, 200);
      const auth = await f.server.authenticate({ headers: { authorization: 'Bearer ' + result.body.access_token }, context: ctx });
      assert.equal(auth.clientId, service.id);
      await f.server.close({ timeoutMs: 50 });
      await eventually(() => failures.length > index);
      assert.equal(failures[index]!.eventName, 'token_issued');
      assert.equal(failures[index]!.reason, index === 2 ? 'delivery_timeout' : 'delivery_failed');
    } finally { await f.server.close({ timeoutMs: 100 }); }
  }
  assert.equal(eventCount, 3);
  assert.equal(JSON.stringify(failures).includes('private-'), false);
  assert.ok(failures.every(failure => Object.isFrozen(failure) && !('error' in failure) && !('cause' in failure)));
});
