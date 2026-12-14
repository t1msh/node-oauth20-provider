import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { createAuthorizationServer, OAuthError } from '../src/index.ts';
import type {
  AuthorizationCodeStore, AuthorizationIdentity, AuthorizationResult,
  AuthorizationServer, AuthorizationCodeServerOptions, Client, ConsentChallenge,
  ConsentRecord, ConsentStore, HttpResponse, RequestContext, TokenRequest,
} from '../src/index.ts';
import { createMemoryStore } from '../adapters/storage/memory/store.ts';
import { createSqliteStore } from '../adapters/storage/sqlite/store.ts';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const startedAt = 1_700_000_000_000;
const redirectUri = 'https://client.example/callback?existing=keep';
const verifier = 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk';
const challenge = createHash('sha256').update(verifier).digest('base64url');
const identity: AuthorizationIdentity = {
  subjectId: 'alice', sessionId: 'opaque-authenticated-session-for-alice-0123456789',
};
const publicClient: Client = {
  id: 'public', type: 'public', grantTypes: ['authorization_code'],
  authenticationMethods: ['none'], scopes: ['read', 'write'], defaultScopes: ['read'],
  redirectUris: [redirectUri],
};
const confidentialClient: Client = {
  ...publicClient, id: 'confidential', type: 'confidential',
  authenticationMethods: ['client_secret_basic', 'client_secret_post'],
};
const otherClient: Client = { ...publicClient, id: 'other-public' };

function authorizationQuery(values: Record<string, string | undefined> = {}): string {
  const entries: Record<string, string | undefined> = {
    response_type: 'code', client_id: publicClient.id, redirect_uri: redirectUri,
    code_challenge_method: 'S256', code_challenge: challenge, scope: 'read',
    state: 'state +/%?&=42', ...values,
  };
  const query = new URLSearchParams();
  for (const [key, value] of Object.entries(entries)) if (value !== undefined) query.set(key, value);
  return query.toString();
}

function fixture(overrides: Partial<Omit<AuthorizationCodeServerOptions, 'revocation'>> = {}) {
  const store = createMemoryStore() as AuthorizationCodeStore;
  let currentTime = startedAt;
  const registered = new Map([publicClient, confidentialClient, otherClient].map(client => [client.id, client]));
  const server = createAuthorizationServer({
    store, authorization: {}, resource: 'urn:example:api', clock: () => currentTime,
    clients: { async findClient(id) { return registered.get(id) ?? null; } },
    async authenticateClient(_client, secret) { return secret === 'confidential-secret'; },
    ...overrides,
  });
  return { server, store, registered, setTime(value: number) { currentTime = value; } };
}

function consent(result: AuthorizationResult): ConsentChallenge {
  assert.ok('kind' in result, 'Expected a consent challenge, received ' + JSON.stringify(result));
  assert.equal(result.kind, 'consent');
  return result;
}
function http(result: AuthorizationResult): HttpResponse {
  assert.ok('status' in result, 'Expected an HTTP result');
  return result;
}
function errorCode(result: AuthorizationResult): string | null | undefined {
  const r = http(result);
  return r.headers.Location ? new URL(r.headers.Location).searchParams.get('error') : r.body.error as string | undefined;
}
function authorizationCode(result: HttpResponse): string {
  assert.equal(result.status, 302);
  assert.equal(result.headers['Cache-Control'], 'no-store');
  const uri = new URL(result.headers.Location!);
  const code = uri.searchParams.get('code');
  assert.ok(code, 'Expected an authorization code, received ' + JSON.stringify(result));
  assert.equal(uri.searchParams.get('error'), null);
  return code;
}
function decisionBody(c: ConsentChallenge, decision = 'approve'): string {
  return new URLSearchParams({ transaction_id: c.transactionId, csrf_token: c.csrfToken, decision }).toString();
}
async function issueCode(server: AuthorizationServer, query = authorizationQuery(), ctx?: RequestContext): Promise<string> {
  const c = consent(await server.authorize({ query, identity, ...(ctx === undefined ? {} : { context: ctx }) }));
  return authorizationCode(await server.decide({ body: decisionBody(c), identity,
    ...(ctx === undefined ? {} : { context: ctx }) }));
}
function tokenRequest(code: string, extra: Record<string, string | undefined> = {}, authorization?: string): TokenRequest {
  const fields: Record<string, string | undefined> = {
    grant_type: 'authorization_code', client_id: publicClient.id, code,
    redirect_uri: redirectUri, code_verifier: verifier, ...extra,
  };
  const body = new URLSearchParams();
  for (const [key, value] of Object.entries(fields)) if (value !== undefined) body.set(key, value);
  return { method: 'POST', headers: {
    'content-type': 'application/x-www-form-urlencoded', ...(authorization === undefined ? {} : { authorization }),
  }, body: body.toString() };
}
async function assertTokenWorks(server: AuthorizationServer, result: HttpResponse, ctx?: RequestContext) {
  assert.equal(result.status, 200);
  const token = result.body.access_token;
  assert.equal(typeof token, 'string');
  return server.authenticate({ headers: { authorization: 'Bearer ' + token },
    ...(ctx === undefined ? {} : { context: ctx }) });
}
async function assertTokenRevoked(server: AuthorizationServer, result: HttpResponse) {
  assert.equal(result.status, 200);
  await assert.rejects(server.authenticate({ headers: { authorization: 'Bearer ' + result.body.access_token } }),
    (error: unknown) => error instanceof OAuthError && error.code === 'invalid_token');
}

test('public authorization code + S256 preserves state and query, then authenticates a user-bound token', async () => {
  const f = fixture();
  const c = consent(await f.server.authorize({ query: authorizationQuery(), identity }));
  assert.equal(c.clientId, publicClient.id);
  assert.deepEqual(c.scopes, ['read']);
  assert.equal(c.resource, 'urn:example:api');
  const result = await f.server.decide({ body: decisionBody(c), identity });
  const uri = new URL(result.headers.Location!);
  assert.equal(uri.searchParams.get('existing'), 'keep');
  assert.equal(uri.searchParams.get('state'), 'state +/%?&=42');
  const issued = await f.server.token(tokenRequest(authorizationCode(result)));
  const auth = await assertTokenWorks(f.server, issued);
  assert.equal(auth.clientId, publicClient.id);
  assert.equal(auth.subjectId, identity.subjectId);
  assert.deepEqual(auth.scopes, ['read']);
  assert.equal(issued.body.refresh_token, undefined);
});

test('confidential authorization code requires registered client authentication as well as PKCE', async () => {
  for (const method of ['basic', 'post']) {
    const f = fixture();
    const code = await issueCode(f.server, authorizationQuery({ client_id: confidentialClient.id }));
    const authorization = method === 'basic' ? 'Basic ' + Buffer.from('confidential:confidential-secret').toString('base64') : undefined;
    const issued = await f.server.token(tokenRequest(code, {
      client_id: method === 'basic' ? undefined : confidentialClient.id,
      client_secret: method === 'post' ? 'confidential-secret' : undefined,
    }, authorization));
    assert.equal((await assertTokenWorks(f.server, issued)).clientId, confidentialClient.id);
  }
  const f = fixture();
  const code = await issueCode(f.server, authorizationQuery({ client_id: confidentialClient.id }));
  assert.equal(errorCode(await f.server.token(tokenRequest(code, { client_id: confidentialClient.id }))), 'invalid_client');
  assert.equal(errorCode(await f.server.token(tokenRequest(code, { client_id: confidentialClient.id, client_secret: 'wrong' }))), 'invalid_client');
});

test('approval and denial preserve the encoding and order of registered query parameters', async () => {
  const f = fixture();
  const uri = 'https://client.example/callback?view=A%20B&mode=~&view=B%2BC';
  f.registered.set(publicClient.id, { ...publicClient, redirectUris: [uri] });
  try {
    for (const decision of ['approve', 'deny']) {
      const request = consent(await f.server.authorize({ query: authorizationQuery({ redirect_uri: uri }), identity }));
      const result = await f.server.decide({ body: decisionBody(request, decision), identity });
      assert.ok(result.headers.Location?.startsWith(uri + '&'));
    }
  } finally { await f.server.close(); }
});

test('unknown clients and non-exact redirects never produce an error redirect', async () => {
  const f = fixture();
  const badQueries = [
    authorizationQuery({ client_id: 'unknown', redirect_uri: 'https://attacker.invalid/callback' }),
    authorizationQuery({ client_id: undefined }), authorizationQuery({ redirect_uri: undefined }),
    authorizationQuery({ redirect_uri: redirectUri + '&injected=true' }),
    authorizationQuery({ redirect_uri: 'https://client.example.attacker.invalid/callback?existing=keep' }),
    authorizationQuery({ redirect_uri: 'https://client.example/callback/extra?existing=keep' }),
    authorizationQuery({ redirect_uri: redirectUri + '#fragment' }),
  ];
  for (const query of badQueries) {
    const result = http(await f.server.authorize({ query, identity }));
    assert.notEqual(result.status, 302);
    assert.equal(result.headers.Location, undefined);
    assert.notEqual(result.status, 200);
  }
});

test('unsafe registered redirect URIs are rejected, while exact native loopback URIs work', async () => {
  for (const uri of ['http://client.example/callback', 'https://client.example/callback#fragment',
    'https://*.example/callback', 'javascript:alert(1)', 'https://user:password@client.example/callback']) {
    const f = fixture();
    f.registered.set(publicClient.id, { ...publicClient, redirectUris: [uri] });
    const result = http(await f.server.authorize({ query: authorizationQuery({ redirect_uri: uri }), identity }));
    assert.notEqual(result.status, 302, uri);
    assert.equal(result.headers.Location, undefined, uri);
  }
  for (const uri of ['http://127.0.0.1:32123/callback', 'http://[::1]:32123/callback']) {
    const f = fixture();
    f.registered.set(publicClient.id, { ...publicClient, redirectUris: [uri] });
    const code = await issueCode(f.server, authorizationQuery({ redirect_uri: uri }));
    await assertTokenWorks(f.server, await f.server.token(tokenRequest(code, { redirect_uri: uri })));
  }
});

test('PKCE is mandatory and S256-only for public and confidential authorization requests', async () => {
  for (const clientId of [publicClient.id, confidentialClient.id]) {
    for (const params of [
      { code_challenge: undefined }, { code_challenge_method: undefined },
      { code_challenge_method: 'plain' }, { code_challenge_method: 'unknown' },
      { code_challenge: 'short' }, { code_challenge: challenge + '=' },
      { code_challenge: 'a'.repeat(42) + '+' },
    ]) {
      const f = fixture();
      const result = await f.server.authorize({ query: authorizationQuery({ ...params, client_id: clientId }), identity });
      assert.equal(errorCode(result), 'invalid_request');
    }
  }
});

test('malformed and duplicate authorization parameters cannot create consent transactions', async () => {
  const f = fixture();
  for (const query of [authorizationQuery() + '&client_id=public', authorizationQuery() + '&state=other',
    authorizationQuery() + '&code_challenge=', authorizationQuery() + '&scope=write',
    authorizationQuery() + '&x=1&x=2', authorizationQuery() + '&bad=%GG']) {
    const result = await f.server.authorize({ query, identity });
    assert.equal(errorCode(result), 'invalid_request');
  }
  assert.equal(errorCode(await f.server.authorize({ query: authorizationQuery({ response_type: 'token' }), identity })), 'unsupported_response_type');
  assert.equal(errorCode(await f.server.authorize({ query: authorizationQuery({ scope: 'admin' }), identity })), 'invalid_scope');
});

test('consent decisions are bound to subject, authenticated session and CSRF without consuming on mismatch', async () => {
  const f = fixture();
  const c = consent(await f.server.authorize({ query: authorizationQuery(), identity }));
  const badRequests = [
    { body: decisionBody(c), identity: { ...identity, subjectId: 'mallory' } },
    { body: decisionBody(c), identity: { ...identity, sessionId: 'another-authenticated-session-0123456789' } },
    { body: new URLSearchParams({ transaction_id: c.transactionId, csrf_token: 'wrong', decision: 'approve' }).toString(), identity },
    { body: new URLSearchParams({ transaction_id: c.transactionId, decision: 'approve' }).toString(), identity },
    { body: decisionBody(c) + '&csrf_token=' + c.csrfToken, identity },
    { body: decisionBody(c) + '&client_id=other-public', identity },
    { body: decisionBody(c) + '&redirect_uri=https%3A%2F%2Fattacker.invalid', identity },
    { body: decisionBody(c) + '&scope=write', identity },
  ];
  for (const request of badRequests) {
    const result = await f.server.decide(request);
    assert.notEqual(result.status, 302);
    assert.equal(result.headers.Location, undefined);
  }
  authorizationCode(await f.server.decide({ body: decisionBody(c), identity }));
  const repeated = await f.server.decide({ body: decisionBody(c), identity });
  assert.notEqual(repeated.status, 302);
});

test('denying consent returns access_denied and consumes the transaction once', async () => {
  const f = fixture();
  const c = consent(await f.server.authorize({ query: authorizationQuery(), identity }));
  const result = await f.server.decide({ body: decisionBody(c, 'deny'), identity });
  assert.equal(result.status, 302);
  assert.equal(errorCode(result), 'access_denied');
  assert.equal(new URL(result.headers.Location!).searchParams.get('code'), null);
  assert.equal(new URL(result.headers.Location!).searchParams.get('state'), 'state +/%?&=42');
  assert.notEqual((await f.server.decide({ body: decisionBody(c), identity })).status, 302);
});

test('transaction expiry and code expiry are enforced at their exact boundaries', async () => {
  const expired = fixture({ authorization: { transactionTtl: 1, codeTtl: 1 } });
  const c = consent(await expired.server.authorize({ query: authorizationQuery(), identity }));
  expired.setTime(startedAt + 1000);
  assert.notEqual((await expired.server.decide({ body: decisionBody(c), identity })).status, 302);
  const f = fixture({ authorization: { codeTtl: 1 } });
  const code = await issueCode(f.server);
  f.setTime(startedAt + 1000);
  assert.equal(errorCode(await f.server.token(tokenRequest(code))), 'invalid_grant');
});

test('missing, malformed and wrong verifiers cannot consume or bypass an authorization code', async () => {
  const f = fixture();
  const code = await issueCode(f.server);
  for (const value of [undefined, 'short', 'a'.repeat(129), 'x'.repeat(42) + '!', 'x'.repeat(43)]) {
    const result = await f.server.token(tokenRequest(code, { code_verifier: value }));
    assert.notEqual(result.status, 200);
    assert.ok(['invalid_request', 'invalid_grant'].includes(errorCode(result)!));
  }
  await assertTokenWorks(f.server, await f.server.token(tokenRequest(code)));
});

test('wrong client, redirect or tenant cannot redeem a code', async () => {
  const f = fixture();
  const code = await issueCode(f.server);
  assert.equal(errorCode(await f.server.token(tokenRequest(code, { client_id: otherClient.id }))), 'invalid_grant');
  assert.equal(errorCode(await f.server.token(tokenRequest(code, { redirect_uri: redirectUri + '&other=x' }))), 'invalid_grant');
  assert.notEqual((await f.server.token({ ...tokenRequest(code), context: { tenantId: 'other-tenant' } })).status, 200);
  await assertTokenWorks(f.server, await f.server.token(tokenRequest(code)));
});

test('authorization and consent transaction data remain isolated between tenants', async () => {
  const tenantClient: Client = { ...publicClient, tenantId: 'tenant-a' };
  const f = fixture({ clients: { async findClient() { return tenantClient; } } });
  const ctx = { tenantId: 'tenant-a' };
  const c = consent(await f.server.authorize({ query: authorizationQuery(), identity, context: ctx }));
  assert.notEqual((await f.server.decide({ body: decisionBody(c), identity, context: { tenantId: 'tenant-b' } })).status, 302);
  const code = authorizationCode(await f.server.decide({ body: decisionBody(c), identity, context: ctx }));
  const issued = await f.server.token({ ...tokenRequest(code), context: ctx });
  assert.equal((await assertTokenWorks(f.server, issued, ctx)).tenantId, ctx.tenantId);
});

test('valid replay denies exchange and revokes access tokens previously issued from that code', async () => {
  const f = fixture();
  const code = await issueCode(f.server);
  const issued = await f.server.token(tokenRequest(code));
  await assertTokenWorks(f.server, issued);
  assert.equal(errorCode(await f.server.token(tokenRequest(code))), 'invalid_grant');
  await assertTokenRevoked(f.server, issued);
});

test('valid replay still revokes a live access token after the short-lived code has expired', async () => {
  const f = fixture({ authorization: { codeTtl: 1 } });
  const code = await issueCode(f.server);
  const issued = await f.server.token(tokenRequest(code));
  f.setTime(startedAt + 1001);
  await assertTokenWorks(f.server, issued);
  assert.equal(errorCode(await f.server.token(tokenRequest(code))), 'invalid_grant');
  await assertTokenRevoked(f.server, issued);
});

test('invalid replay proofs do not revoke the legitimate issued grant', async () => {
  const f = fixture();
  const code = await issueCode(f.server);
  const issued = await f.server.token(tokenRequest(code));
  await assertTokenWorks(f.server, issued);
  for (const extra of [{ code_verifier: 'x'.repeat(43) }, { client_id: otherClient.id },
    { redirect_uri: 'https://other.example/callback' }]) {
    assert.notEqual((await f.server.token(tokenRequest(code, extra))).status, 200);
    await assertTokenWorks(f.server, issued);
  }
});

test('two providers sharing a store atomically approve and exchange a code once', async () => {
  const f = fixture();
  const g = fixture({ store: f.store });
  const c = consent(await f.server.authorize({ query: authorizationQuery(), identity }));
  const approvals = await Promise.all([f.server.decide({ body: decisionBody(c), identity }),
    g.server.decide({ body: decisionBody(c), identity })]);
  assert.equal(approvals.filter(r => r.status === 302).length, 1);
  const code = authorizationCode(approvals.find(r => r.status === 302)!);
  const exchanges = await Promise.all([f.server.token(tokenRequest(code)), g.server.token(tokenRequest(code))]);
  assert.equal(exchanges.filter(r => r.status === 200).length, 1);
  assert.equal(errorCode(exchanges.find(r => r.status !== 200)!), 'invalid_grant');
  await assertTokenRevoked(f.server, exchanges.find(r => r.status === 200)!);
});

test('expiry is rechecked inside atomic redemption after asynchronous lifetime policy', async () => {
  let armed = false;
  let entered!: () => void;
  let resume!: () => void;
  const waiting = new Promise<void>(resolve => { entered = resolve; });
  const delay = new Promise<void>(resolve => { resume = resolve; });
  const f = fixture({ authorization: { codeTtl: 1 }, policy: {
    async accessTokenLifetime() { if (armed) { entered(); await delay; } return 60; },
  } });
  const code = await issueCode(f.server);
  armed = true;
  const issuing = f.server.token(tokenRequest(code));
  await Promise.race([waiting, issuing.then(() => assert.fail('Expected the lifetime policy to be awaited'))]);
  f.setTime(startedAt + 1000);
  resume();
  assert.equal(errorCode(await issuing), 'invalid_grant');
});

test('authorization policy may narrow consent and token scopes but cannot widen them', async () => {
  const f = fixture({ policy: { async authorizeAuthorizationCode() { return { scopes: ['read'] }; } } });
  const c = consent(await f.server.authorize({ query: authorizationQuery({ scope: 'read write' }), identity }));
  assert.deepEqual(c.scopes, ['read']);
  const code = authorizationCode(await f.server.decide({ body: decisionBody(c), identity }));
  const issued = await f.server.token(tokenRequest(code));
  assert.equal(issued.body.scope, 'read');
  assert.deepEqual((await assertTokenWorks(f.server, issued)).scopes, ['read']);
  const bad = fixture({ policy: { async authorizeAuthorizationCode() { return { scopes: ['read', 'write'] }; } } });
  assert.equal(errorCode(await bad.server.authorize({ query: authorizationQuery({ scope: 'read' }), identity })), 'server_error');
});

test('transaction persistence and code/token commit failures do not reveal credentials or return success', async () => {
  const internal = new Error('SQL password=secret-code internal.example');
  const storage = createMemoryStore() as AuthorizationCodeStore;
  const brokenTransaction = fixture({ store: { ...storage,
    async saveAuthorizationTransaction() { throw internal; },
  } as AuthorizationCodeStore });
  const failedBegin = await brokenTransaction.server.authorize({ query: authorizationQuery(), identity });
  assert.equal(errorCode(failedBegin), 'server_error');
  assert.equal(JSON.stringify(failedBegin).includes(internal.message), false);
  const failedApprovalStore = createMemoryStore() as AuthorizationCodeStore;
  const failedApproval = fixture({ store: { ...failedApprovalStore,
    async completeAuthorizationTransaction() { throw internal; },
  } as AuthorizationCodeStore });
  const c = consent(await failedApproval.server.authorize({ query: authorizationQuery(), identity }));
  const approval = await failedApproval.server.decide({ body: decisionBody(c), identity });
  assert.equal(errorCode(approval), 'server_error');
  assert.equal(approval.headers.Location ? new URL(approval.headers.Location).searchParams.get('code') : null, null);
  const failedExchangeStore = createMemoryStore() as AuthorizationCodeStore;
  const failedExchange = fixture({ store: { ...failedExchangeStore,
    async redeemAuthorizationCode() { throw internal; },
  } as AuthorizationCodeStore });
  const code = await issueCode(failedExchange.server);
  const issued = await failedExchange.server.token(tokenRequest(code));
  assert.equal(errorCode(issued), 'server_error');
  assert.equal(issued.body.access_token, undefined);
  assert.equal(JSON.stringify(issued).includes(internal.message), false);
});

function consentStorage() {
  let record: ConsentRecord | null = null;
  const store: ConsentStore = {
    async findConsent() { return record; },
    async saveConsent(value) { record = structuredClone(value); },
  };
  return { store, get record() { return record; }, set(value: ConsentRecord | null) { record = value; } };
}

test('saved consent is reusable only for covered scopes and resource/subject/client/tenant bindings', async () => {
  const remembered = consentStorage();
  const f = fixture({ authorization: { consentStore: remembered.store } });
  const initialCode = await issueCode(f.server);
  assert.ok(initialCode);
  assert.deepEqual(remembered.record?.scopes, ['read']);
  authorizationCode(http(await f.server.authorize({ query: authorizationQuery(), identity })));
  consent(await f.server.authorize({ query: authorizationQuery({ scope: 'read write' }), identity }));
  const original = remembered.record!;
  for (const changed of [
    { subjectId: 'someone-else' }, { clientId: otherClient.id }, { tenantId: 'another-tenant' },
    { resource: 'urn:another-api' }, { expiresAt: startedAt }, { revokedAt: startedAt },
  ]) {
    remembered.set({ ...original, ...changed });
    consent(await f.server.authorize({ query: authorizationQuery(), identity }));
  }
});

test('consent store failure fails closed instead of silently approving the request', async () => {
  const f = fixture({ authorization: { consentStore: {
    async findConsent() { throw new Error('internal consent DB password'); }, async saveConsent() {},
  } } });
  const result = await f.server.authorize({ query: authorizationQuery(), identity });
  assert.equal(errorCode(result), 'server_error');
  assert.equal(JSON.stringify(result).includes('internal consent DB password'), false);
});

test('denying expanded consent never broadens or replaces the previously granted scopes', async () => {
  const remembered = consentStorage();
  const f = fixture({ authorization: { consentStore: remembered.store } });
  await issueCode(f.server);
  const expanded = consent(await f.server.authorize({ query: authorizationQuery({ scope: 'read write' }), identity }));
  assert.equal(errorCode(await f.server.decide({ body: decisionBody(expanded, 'deny'), identity })), 'access_denied');
  assert.deepEqual(remembered.record?.scopes, ['read']);
  authorizationCode(http(await f.server.authorize({ query: authorizationQuery(), identity })));
  consent(await f.server.authorize({ query: authorizationQuery({ scope: 'read write' }), identity }));
});

test('transactions and codes persist hashes rather than raw session, CSRF, transaction or code secrets', async () => {
  const memory = createMemoryStore() as AuthorizationCodeStore;
  let transaction: unknown;
  let codeRecord: unknown;
  const f = fixture({ store: {
    ...memory,
    async saveAuthorizationTransaction(record) { transaction = record; await memory.saveAuthorizationTransaction(record); },
    async completeAuthorizationTransaction(input) { codeRecord = input.code; return memory.completeAuthorizationTransaction(input); },
  } as AuthorizationCodeStore });
  const c = consent(await f.server.authorize({ query: authorizationQuery(), identity }));
  for (const raw of [c.transactionId, c.csrfToken, identity.sessionId]) {
    assert.equal(JSON.stringify(transaction).includes(raw), false);
  }
  const code = authorizationCode(await f.server.decide({ body: decisionBody(c), identity }));
  assert.equal(JSON.stringify(codeRecord).includes(code), false);
  await assertTokenWorks(f.server, await f.server.token(tokenRequest(code)));
});

test('saved consent expiring during asynchronous registration lookup requires fresh consent', async () => {
  let consentRead = false;
  const f: ReturnType<typeof fixture> = fixture({
    clients: { async findClient(id) {
      if (consentRead) { await Promise.resolve(); f.setTime(startedAt + 1001); }
      return id === publicClient.id ? publicClient : null;
    } },
    authorization: { consentStore: {
      async findConsent() {
        consentRead = true;
        return { subjectId: identity.subjectId, clientId: publicClient.id, resource: 'urn:example:api',
          scopes: ['read'], expiresAt: startedAt + 1000 };
      },
      async saveConsent() {},
    } },
  });
  const result = await f.server.authorize({ query: authorizationQuery(), identity });
  consent(result);
});

test('saved consent revoked during registration lookup is reread before automatic approval', async () => {
  let consentRead = false;
  let remembered: ConsentRecord = { subjectId: identity.subjectId, clientId: publicClient.id,
    resource: 'urn:example:api', scopes: ['read'], expiresAt: startedAt + 60_000 };
  const f = fixture({
    clients: { async findClient(id) {
      if (consentRead) { await Promise.resolve(); remembered = { ...remembered, revokedAt: startedAt }; }
      return id === publicClient.id ? publicClient : null;
    } },
    authorization: { consentStore: {
      async findConsent() { consentRead = true; return remembered; },
      async saveConsent() {},
    } },
  });
  consent(await f.server.authorize({ query: authorizationQuery(), identity }));
});

test('a shared SQLite store can issue and exchange a code from current consent', async () => {
  const store = createSqliteStore({ filename: ':memory:', clock: () => startedAt });
  const f = fixture({ store, authorization: { consentStore: store } });
  try {
    await issueCode(f.server);
    const code = authorizationCode(http(await f.server.authorize({ query: authorizationQuery(), identity })));
    await assertTokenWorks(f.server, await f.server.token(tokenRequest(code)));
  } finally { await f.server.close(); }
});

test('the token endpoint does not read the injected clock after consuming a code', async () => {
  const memory = createMemoryStore();
  let consumed = false;
  let lateReads = 0;
  const f = fixture({
    clock() {
      if (consumed) { lateReads++; throw new Error('clock offline'); }
      return startedAt;
    },
    store: { ...memory, async redeemAuthorizationCode(input, operation) {
      const result = await memory.redeemAuthorizationCode(input, operation);
      consumed = true;
      return result;
    } },
  });
  try {
    const code = await issueCode(f.server);
    const result = await f.server.token(tokenRequest(code));
    assert.equal(result.status, 200);
    assert.equal(lateReads, 0);
    consumed = false;
    await assertTokenWorks(f.server, result);
  } finally { await f.server.close(); }
});

test('SQLite rejects a consent revoked on another connection before the code commit', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'oauth-consent-'));
  const options = { filename: join(dir, 'consent.db'), clock: () => startedAt };
  const sqlite = createSqliteStore(options);
  const admin = createSqliteStore(options);
  const original = { subjectId: identity.subjectId, clientId: publicClient.id,
    resource: 'urn:example:api', scopes: ['read'], expiresAt: startedAt + 60_000 };
  let attemptedCode: string | undefined;
  const store: typeof sqlite = { ...sqlite, async completeAuthorizationTransaction(input, operation) {
    attemptedCode = input.code?.codeHash;
    await admin.saveConsent({ ...original, revokedAt: startedAt });
    return sqlite.completeAuthorizationTransaction(input, operation);
  } };
  const f = fixture({ store, authorization: { consentStore: store } });
  try {
    await admin.saveConsent(original);
    const result = await f.server.authorize({ query: authorizationQuery(), identity });
    assert.ok(attemptedCode);
    assert.equal((await admin.findConsent(original))?.revokedAt, startedAt);
    assert.equal(await sqlite.findAuthorizationCode(attemptedCode), null);
    assert.ok('kind' in result || !result.headers.Location);
  } finally {
    await f.server.close();
    await admin.close?.();
    await rm(dir, { recursive: true, force: true });
  }
});

test('revocation in an independent consent store during approval withholds the code', async () => {
  const remembered = consentStorage();
  const memory = createMemoryStore();
  const original = { subjectId: identity.subjectId, clientId: publicClient.id,
    resource: 'urn:example:api', scopes: ['read'], expiresAt: startedAt + 60_000 };
  remembered.set(original);
  const store: AuthorizationCodeStore = { ...memory, async completeAuthorizationTransaction(input, operation) {
    remembered.set({ ...original, revokedAt: startedAt });
    return memory.completeAuthorizationTransaction(input, operation);
  } };
  const f = fixture({ store, authorization: { consentStore: remembered.store } });
  try {
    const result = http(await f.server.authorize({ query: authorizationQuery(), identity }));
    assert.equal(result.headers.Location, undefined);
    assert.equal(result.body.error, 'invalid_request');
  } finally { await f.server.close(); }
});

test('saved consent expiring while the atomic approval is pending never exposes an authorization code', async () => {
  const memory = createMemoryStore() as AuthorizationCodeStore;
  let completeAttempted = false;
  const f: ReturnType<typeof fixture> = fixture({
    store: { ...memory, async completeAuthorizationTransaction(input) {
      completeAttempted = true;
      await Promise.resolve();
      f.setTime(startedAt + 1001);
      // A durable adapter must obtain its commit-time clock rather than reuse
      // a stale timestamp sent before an asynchronous database operation.
      return memory.completeAuthorizationTransaction({ ...input, now: startedAt + 1001 });
    } } as AuthorizationCodeStore,
    authorization: { consentStore: {
      async findConsent() {
        return { subjectId: identity.subjectId, clientId: publicClient.id, resource: 'urn:example:api',
          scopes: ['read'], expiresAt: startedAt + 1000 };
      },
      async saveConsent() {},
    } },
  });
  const result = await f.server.authorize({ query: authorizationQuery(), identity });
  assert.equal(completeAttempted, true);
  const rejected = http(result);
  assert.equal(rejected.headers.Location ? new URL(rejected.headers.Location).searchParams.get('code') : null, null);
  assert.ok(errorCode(rejected));
});
