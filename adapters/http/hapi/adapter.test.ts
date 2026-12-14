import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import type { ConsentChallenge } from '../../../src/index.ts';
import { BASIC, CLIENT, FORM_HEADERS, IDENTITY, INITIAL_TIME, PUBLIC_CLIENT, REDIRECT_URI, VERIFIER,
  authorizationUrl, contextFromApp, decisionBody, duplicateAuthorizationRequest, fixture, json, realRequest, tokenInput } from './test-fixtures.ts';
import type { HapiOAuthAppState } from './index.ts';

test('Hapi HEAD /authorize cannot start a browser transaction', async () => {
  let identities = 0;
  const f = fixture({ getIdentity() { identities++; return IDENTITY; } });
  try {
    const result = await f.inject({ method: 'HEAD', url: authorizationUrl() });
    assert.ok(result.statusCode >= 400 && result.statusCode < 500);
    assert.equal(identities, 0);
    assert.equal(result.headers.location, undefined);
  } finally { await f.close(); }
});

test('native Hapi routes issue service tokens and Bearer pre-handlers enforce immutable authority', async () => {
  const f = fixture();
  try {
    const token = await f.inject(tokenInput());
    assert.equal(token.statusCode, 200);
    assert.equal(token.headers['cache-control'], 'no-store');
    const access = String(json(token).access_token);
    const saved = await f.store.findAccessToken(createHash('sha256').update(access).digest('hex'));
    assert.ok(saved);
    assert.equal(JSON.stringify(saved).includes(access), false);
    const resource = await f.inject({ url: '/resource', headers: { authorization: 'Bearer ' + access } });
    assert.equal(resource.statusCode, 200);
    const auth = (resource.request.app as HapiOAuthAppState).oauth!;
    assert.equal(auth.clientId, CLIENT.id);
    assert.ok(Object.isFrozen(auth));
    assert.ok(Object.isFrozen(auth.scopes));
    const denied = await f.inject({ url: '/write', headers: { authorization: 'Bearer ' + access } });
    assert.equal(denied.statusCode, 403);
    assert.equal(json(denied).error, 'insufficient_scope');
    const wrongResource = await f.inject({ url: '/other-resource', headers: { authorization: 'Bearer ' + access } });
    assert.equal(json(wrongResource).error, 'invalid_token');
    const missing = await f.inject('/resource');
    assert.equal(missing.statusCode, 401);
    assert.equal(missing.headers['www-authenticate'], 'Bearer');
    assert.equal((missing.request.app as HapiOAuthAppState).oauth, undefined);
    f.setTime(INITIAL_TIME + 3_600_000);
    assert.equal((await f.inject({ url: '/resource', headers: { authorization: 'Bearer ' + access } })).statusCode, 401);
  } finally { await f.close(); }
});

test('Hapi retains duplicate raw headers and form fields and returns safe payload failures', async () => {
  const f = fixture();
  try {
    for (const body of ['grant_type=client_credentials&grant_type=client_credentials', 'grant_type=%ZZ']) {
      const result = await f.inject(tokenInput(body));
      assert.equal(result.statusCode, 400);
      assert.equal(json(result).error, 'invalid_request');
    }
    // Shot accepts arrays at runtime; its headers declaration exposes strings only.
    const duplicate = await f.inject({ ...tokenInput(), headers: { ...FORM_HEADERS,
      authorization: [BASIC, BASIC] as unknown as string } });
    assert.equal(duplicate.statusCode, 400);
    assert.equal(json(duplicate).error, 'invalid_request');
    const invalidSecret = await f.inject({ ...tokenInput(), headers: { ...FORM_HEADERS,
      authorization: 'Basic ' + Buffer.from('client:wrong').toString('base64') } });
    assert.equal(invalidSecret.statusCode, 401);
    assert.equal(invalidSecret.headers['www-authenticate'], 'Basic realm="token"');
    for (const contentType of ['application/json', 'application/x-www-form-urlencoded;charset=latin1']) {
      const result = await f.inject({ ...tokenInput(), headers: { authorization: BASIC, 'content-type': contentType } });
      assert.equal(json(result).error, 'invalid_request');
    }
    const large = await f.inject(tokenInput('grant_type=client_credentials&padding=' + 'x'.repeat(16 * 1024)));
    assert.equal(large.statusCode, 413);
    assert.deepEqual(json(large), { error: 'invalid_request', error_description: 'Request body is too large' });
    const invalidUtf8 = await f.inject({ ...tokenInput(), payload: Buffer.from([0xff]) });
    assert.equal(json(invalidUtf8).error, 'invalid_request');
    assert.equal((await f.inject('/token')).statusCode, 404);
  } finally { await f.close(); }
});

test('Hapi preserves the host consent CSP and enforces privacy headers', async () => {
  const policy = "form-action 'self'; frame-ancestors 'none'";
  const f = fixture({
    renderConsent(_challenge, _request, h) {
      return h.response('consent').header('Content-Security-Policy', policy)
        .header('Cache-Control', 'public').header('Referrer-Policy', 'unsafe-url');
    },
  });
  try {
    const result = await f.inject(authorizationUrl());
    assert.equal(result.statusCode, 200);
    assert.equal(result.headers['content-security-policy'], policy);
    assert.equal(result.headers['cache-control'], 'no-store');
    assert.equal(result.headers['referrer-policy'], 'no-referrer');
  } finally { await f.close(); }
});

test('native consent, PKCE, refresh and replay use host identity and preserve raw state', async () => {
  const f = fixture();
  try {
    const consent = await f.inject(authorizationUrl());
    assert.equal(consent.statusCode, 200);
    assert.equal(consent.headers['cache-control'], 'no-store');
    assert.equal(consent.headers['referrer-policy'], 'no-referrer');
    assert.match(String(consent.headers['content-security-policy']), /frame-ancestors 'none'/);
    const challenge = json(consent) as unknown as ConsentChallenge;
    assert.equal(challenge.kind, 'consent');
    const bad = await f.inject({ method: 'POST', url: '/decision', headers: FORM_HEADERS,
      payload: decisionBody(challenge).replace(challenge.csrfToken, 'wrong') });
    assert.equal(json(bad).error, 'invalid_request');
    const decision = await f.inject({ method: 'POST', url: '/decision', headers: FORM_HEADERS, payload: decisionBody(challenge) });
    assert.equal(decision.statusCode, 302);
    const location = new URL(String(decision.headers.location));
    assert.equal(location.searchParams.get('existing'), 'keep');
    assert.equal(location.searchParams.get('state'), 'state +/%');
    const code = location.searchParams.get('code')!;
    const exchange = { method: 'POST', url: '/token', headers: FORM_HEADERS,
      payload: new URLSearchParams({ grant_type: 'authorization_code', client_id: PUBLIC_CLIENT.id,
        code, redirect_uri: REDIRECT_URI, code_verifier: VERIFIER }).toString() };
    const token = await f.inject(exchange);
    assert.equal(token.statusCode, 200);
    const access = String(json(token).access_token);
    const resource = await f.inject({ url: '/resource', headers: { authorization: 'Bearer ' + access } });
    assert.equal(json(resource).subjectId, IDENTITY.subjectId);
    const rotated = await f.inject({ method: 'POST', url: '/token', headers: FORM_HEADERS,
      payload: new URLSearchParams({ grant_type: 'refresh_token', client_id: PUBLIC_CLIENT.id,
        refresh_token: String(json(token).refresh_token) }).toString() });
    assert.equal(rotated.statusCode, 200);
    assert.notEqual(json(rotated).refresh_token, json(token).refresh_token);
    assert.equal(json(await f.inject(exchange)).error, 'invalid_grant');
    assert.equal((await f.inject({ url: '/resource', headers: { authorization: 'Bearer ' + access } })).statusCode, 401);
    assert.equal(json(await f.inject(authorizationUrl() + '&client_id=public')).error, 'invalid_request');
  } finally { await f.close(); }
});

test('browser identity is host-owned and parsed payload overrides cannot hide duplicate fields', async () => {
  const f = fixture({ getIdentity() { return null; } });
  try {
    const missing = await f.inject(authorizationUrl());
    assert.equal(missing.statusCode, 401);
    assert.equal(json(missing).error, 'access_denied');
    assert.equal(missing.headers.location, undefined);
    f.native.ext('onRequest', function overrideBody(request, h) {
      // Hapi permits onRequest payload replacement; its declaration is readonly.
      (request as { payload: unknown }).payload = { grant_type: 'client_credentials' };
      return h.continue;
    });
    const parsed = await f.inject(tokenInput());
    assert.equal(parsed.statusCode, 400);
    assert.equal(json(parsed).error, 'invalid_request');
  } finally { await f.close(); }
});

test('trusted context reaches hooks and independent Hapi requests cannot share tenant authority', async () => {
  const seen: unknown[] = [];
  const f = fixture({ adapter: { getContext: contextFromApp }, core: { policy: {
    async authorizeClientCredentials(input) { seen.push(input.context); assert.ok(Object.isFrozen(input.context.attributes)); return {}; },
  } } });
  try {
    const [a, b] = await Promise.all([
      f.inject({ ...tokenInput(), app: { tenantId: 'a', attributes: { device: 'device-a' } } }),
      f.inject({ ...tokenInput(), app: { tenantId: 'b', attributes: { device: 'device-b' } } }),
    ]);
    assert.equal(a.statusCode, 200); assert.equal(b.statusCode, 200); assert.equal(seen.length, 2);
    const access = String(json(a).access_token);
    const own = await f.inject({ url: '/resource', app: { tenantId: 'a' }, headers: { authorization: 'Bearer ' + access } });
    const other = await f.inject({ url: '/resource', app: { tenantId: 'b' }, headers: { authorization: 'Bearer ' + access } });
    assert.equal(own.statusCode, 200); assert.equal(other.statusCode, 401);
    assert.notEqual(own.request.app, other.request.app);
    assert.equal(JSON.stringify(a.result).includes('device-a'), false);
  } finally { await f.close(); }
});

test('real Hapi HTTP preserves raw duplicates, body limits and the complete browser code flow', async () => {
  const f = fixture({ adapter: { getContext() { return { requestId: 'trusted-http' }; } } });
  try {
    await f.native.start();
    const base = f.native.info.uri;
    const issued = await realRequest(base, '/token', 'POST', 'grant_type=client_credentials', { ...FORM_HEADERS, authorization: BASIC });
    assert.equal(issued.statusCode, 200);
    const access = String(json(issued).access_token);
    assert.equal((await realRequest(base, '/resource', 'GET', undefined, { authorization: 'Bearer ' + access })).statusCode, 200);
    const duplicate = await duplicateAuthorizationRequest(base);
    assert.equal(duplicate.statusCode, 400); assert.equal(json(duplicate).error, 'invalid_request');
    const large = await realRequest(base, '/token', 'POST', 'x'.repeat(16 * 1024 + 1), FORM_HEADERS);
    assert.equal(large.statusCode, 413); assert.equal(json(large).error, 'invalid_request');
    const consent = await realRequest(base, authorizationUrl());
    assert.equal(consent.statusCode, 200);
    const approved = await realRequest(base, '/decision', 'POST', decisionBody(json(consent) as unknown as ConsentChallenge), FORM_HEADERS);
    assert.equal(approved.statusCode, 302);
    const code = new URL(String(approved.headers.location)).searchParams.get('code')!;
    const exchanged = await realRequest(base, '/token', 'POST', new URLSearchParams({ grant_type: 'authorization_code',
      client_id: PUBLIC_CLIENT.id, code, redirect_uri: REDIRECT_URI, code_verifier: VERIFIER }).toString(), FORM_HEADERS);
    assert.equal(exchanged.statusCode, 200);
    const authenticated = await realRequest(base, '/resource', 'GET', undefined,
      { authorization: 'Bearer ' + String(json(exchanged).access_token) });
    assert.equal(json(authenticated).subjectId, IDENTITY.subjectId);
  } finally { await f.close(); }
});
