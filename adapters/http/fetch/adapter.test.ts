import assert from 'node:assert/strict';
import test from 'node:test';
import { createMemoryStore } from '../../storage/memory/store.ts';
import { basic, browserQuery, fixture, identity, issuer } from '../../../tests/fixtures/management.ts';
import { fetchFlow, form, request } from '../../../tests/fixtures/fetch.ts';
import { FORM_BODY_LIMIT } from '../shared/constants.ts';
import { createFetchAdapter } from './index.ts';

test('Fetch supports consent, PKCE, refresh, Bearer, introspection and revocation', async () => {
  await fetchFlow(createMemoryStore());
});

test('Fetch preserves the host consent CSP and enforces privacy headers', async () => {
  const { core } = fixture();
  const policy = "form-action 'self'; frame-ancestors 'none'";
  const oauth = createFetchAdapter(core, { authorization: {
    getIdentity() { return identity; },
    renderConsent() {
      return new Response('consent', { headers: {
        'content-security-policy': policy, 'cache-control': 'public', 'referrer-policy': 'unsafe-url',
      } });
    },
  } });
  try {
    const result = await oauth.fetch(new Request(issuer + 'authorize?' + browserQuery()));
    assert.equal(result.status, 200);
    assert.equal(result.headers.get('content-security-policy'), policy);
    assert.equal(result.headers.get('cache-control'), 'no-store');
    assert.equal(result.headers.get('referrer-policy'), 'no-referrer');
    assert.equal(await result.text(), 'consent');
  } finally { await core.close(); }
});

test('Fetch routes only enabled endpoints, supports HEAD metadata and preserves Bearer errors', async () => {
  const { core } = fixture({ endpointPaths: { token: '/custom-token' }, revocation: false });
  const oauth = createFetchAdapter(core);
  try {
    const metadata = new URL(core.endpoints.metadata!, issuer);
    const result = await oauth.fetch(new Request(metadata));
    assert.equal((await result.json() as { token_endpoint: string }).token_endpoint, 'https://auth.example/custom-token');
    assert.equal(await (await oauth.fetch(new Request(metadata, { method: 'HEAD' }))).text(), '');
    assert.equal((await oauth.fetch(request('revoke', 'token=unknown'))).status, 404);
    assert.equal((await oauth.fetch(request('token', 'grant_type=client_credentials'))).status, 404);
    const wrongMethod = await oauth.fetch(new Request(new URL('/custom-token', issuer)));
    assert.equal(wrongMethod.status, 405);
    assert.equal(wrongMethod.headers.get('allow'), 'POST');
    const resultToken = await oauth.fetch(request('/custom-token', 'grant_type=client_credentials', 'owner'));
    assert.equal(resultToken.status, 200);
    const invalid = await oauth.authenticate(new Request(issuer + 'resource?access_token=hidden'));
    assert.ok(invalid instanceof Response && invalid.status === 400);
    assert.equal((await oauth.fetch(new Request(issuer + 'authorize?' + browserQuery()))).status, 404);
  } finally { await core.close(); }
});

test('Fetch rejects invalid bytes, duplicate fields, non-form data and oversized streams', async () => {
  const { core } = fixture();
  const oauth = createFetchAdapter(core);
  const headers = { 'content-type': form, authorization: basic('owner') };
  const path = issuer + 'token';
  const grant = 'grant_type=client_credentials';
  try {
    assert.equal((await oauth.fetch(request('token', grant + '&' + grant, 'owner'))).status, 400);
    for (const body of [new Uint8Array([0xff]), new Uint8Array(FORM_BODY_LIMIT + 1)]) {
      const response = await oauth.fetch(new Request(path, { method: 'POST', body, headers }));
      assert.equal(response.status, body.length === 1 ? 400 : 413);
    }
    const used = request('token', grant, 'owner');
    await used.text();
    assert.equal((await oauth.fetch(used)).status, 400);
    for (const type of ['application/json', form + '; charset=latin1', form + ', ' + form]) {
      const invalid = new Request(path, { method: 'POST', body: grant, headers: { ...headers, 'content-type': type } });
      assert.equal((await oauth.fetch(invalid)).status, 400);
    }
    const stream = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(new Uint8Array(FORM_BODY_LIMIT));
        controller.enqueue(new Uint8Array(1));
        controller.close();
      },
    });
    const init = { method: 'POST', headers: { ...headers, 'content-length': '1' }, body: stream, duplex: 'half' };
    assert.equal((await oauth.fetch(new Request(path, init))).status, 413);
  } finally { await core.close(); }
});

test('Fetch cancels stalled body reads before invoking a host callback', async () => {
  const { core } = fixture();
  let cancelled = false;
  let hooks = 0;
  const oauth = createFetchAdapter(core, { operationTimeoutMs: 40, getContext() { hooks++; return {}; } });
  const body = new ReadableStream<Uint8Array>({ cancel() { cancelled = true; } });
  const init = { method: 'POST', headers: { 'content-type': form }, body, duplex: 'half' };
  try {
    const response = await oauth.fetch(new Request(issuer + 'token', init));
    assert.equal(response.status, 500);
    assert.equal(cancelled, true);
    assert.equal(hooks, 0);
  } finally { await core.close(); }
});

test('Fetch blocks HEAD authorization, stale sessions and decision route conflicts', async () => {
  const { core } = fixture();
  let called = 0;
  const authorization = {
    getIdentity() { called++; return null; },
    renderConsent(): Response { throw new Error('No browser session'); },
  };
  const oauth = createFetchAdapter(core, { authorization });
  try {
    assert.throws(() => createFetchAdapter(core, { authorization: { ...authorization, decisionPath: core.endpoints.token } }));
    const path = issuer + 'authorize?' + browserQuery();
    assert.equal((await oauth.fetch(new Request(path, { method: 'HEAD' }))).status, 405);
    assert.equal(called, 0);
    assert.equal((await oauth.fetch(new Request(path))).status, 401);
    assert.equal((await oauth.fetch(request('/decision', 'decision=approve'))).status, 401);
    assert.equal(called, 2);
  } finally { await core.close(); }
});

test('Fetch bounds host hooks, propagates abort and redacts errors', async () => {
  const { core } = fixture();
  const controller = new AbortController();
  let signal: AbortSignal | undefined;
  const oauth = createFetchAdapter(core, { operationTimeoutMs: 100,
    getContext(_request, operation) {
      signal = operation.signal;
      controller.abort();
      return new Promise(() => {});
    } });
  try {
    const input = new Request(issuer + 'orders', { signal: controller.signal });
    const aborted = await oauth.authenticate(input);
    assert.ok(aborted instanceof Response && aborted.status === 500);
    assert.ok(signal?.aborted);
    const slow = createFetchAdapter(core, { operationTimeoutMs: 15, getContext() { return new Promise(() => {}); } });
    assert.equal((await slow.fetch(request('token', 'grant_type=client_credentials', 'owner'))).status, 500);
    const broken = createFetchAdapter(core, { getContext() { throw new Error('private data'); } });
    const error = await broken.fetch(request('token', 'grant_type=client_credentials', 'owner'));
    assert.equal(error.status, 500);
    assert.doesNotMatch(await error.text(), /private data/);
  } finally { await core.close(); }
});
