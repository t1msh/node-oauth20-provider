import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import type { Server } from 'node:http';
import test from 'node:test';
import { createDemoApp } from '../examples/express/app.ts';

const password = 'http-demo-password';
const redirectUri = 'https://client.example/callback?registered=kept';
const verifier = 'a'.repeat(43);
const codeChallenge = createHash('sha256').update(verifier).digest('base64url');
const state = 'state + / ? & <script> 雪';
const publicClient = 'http-demo-public';

function hidden(html: string, name: string): string {
  const match = new RegExp(`name="${name}" value="([^"]+)"`).exec(html);
  assert.ok(match, `Missing hidden ${name}`);
  return match[1]!;
}
function cookie(response: Response): string {
  const value = response.headers.get('set-cookie');
  assert.ok(value);
  assert.match(value, /HttpOnly/i);
  assert.match(value, /SameSite=Lax/i);
  return value.split(';')[0]!;
}
function authorizationQuery(overrides: Record<string, string> = {}): string {
  return new URLSearchParams({ response_type: 'code', client_id: publicClient,
    redirect_uri: redirectUri, scope: 'read', state, code_challenge: codeChallenge,
    code_challenge_method: 'S256', ...overrides }).toString();
}
function form(body: URLSearchParams, session?: string): RequestInit {
  return { method: 'POST', redirect: 'manual', headers: {
    'content-type': 'application/x-www-form-urlencoded', ...(session ? { cookie: session } : {}),
  }, body: body.toString() };
}

async function fixture(loginEnabled = true) {
  const environment: Record<string, string | undefined> = {
    DEMO_CLIENT_ID: 'http-demo', DEMO_CLIENT_SECRET: 'http-secret',
    DEMO_USER_PASSWORD: loginEnabled ? password : undefined, DEMO_REDIRECT_URI: redirectUri,
    OAUTH_SQLITE_PATH: undefined,
  };
  const previous = Object.fromEntries(Object.keys(environment).map(key => [key, process.env[key]]));
  for (const [key, value] of Object.entries(environment)) {
    if (value === undefined) delete process.env[key]; else process.env[key] = value;
  }
  let demo: Awaited<ReturnType<typeof createDemoApp>>;
  try { demo = await createDemoApp(); } finally {
    for (const [key, value] of Object.entries(previous)) {
      if (value === undefined) delete process.env[key]; else process.env[key] = value;
    }
  }
  const listener = await new Promise<Server>((resolve, reject) => {
    const server = demo.app.listen(0, '127.0.0.1', error => error ? reject(error) : resolve(server));
    server.once('error', reject);
  });
  const address = listener.address();
  assert.ok(address && typeof address !== 'string');
  const base = `http://127.0.0.1:${address.port}`;
  return {
    base,
    async begin(query = authorizationQuery()) {
      const response = await fetch(base + '/authorize?' + query, { redirect: 'manual' });
      assert.equal(response.status, 303);
      const loginPath = response.headers.get('location');
      assert.match(loginPath ?? '', /^\/login\?attempt=[\w-]{43}$/);
      const anonymous = cookie(response);
      await response.arrayBuffer();
      const login = await fetch(base + loginPath, { headers: { cookie: anonymous } });
      assert.equal(login.status, 200);
      return { anonymous, csrfToken: hidden(await login.text(), 'csrf_token') };
    },
    async login(query = authorizationQuery()) {
      const pending = await this.begin(query);
      const response = await fetch(base + '/login', form(new URLSearchParams({
        csrf_token: pending.csrfToken, password,
      }), pending.anonymous));
      assert.equal(response.status, 303);
      const authenticated = cookie(response);
      assert.notEqual(authenticated, pending.anonymous);
      const location = response.headers.get('location');
      assert.equal(location, '/authorize?' + query);
      await response.arrayBuffer();
      return { ...pending, authenticated, location };
    },
    async consent(session: string, path = '/authorize?' + authorizationQuery()) {
      const response = await fetch(base + path, { headers: { cookie: session }, redirect: 'manual' });
      assert.equal(response.status, 200);
      assert.equal(response.headers.get('cache-control'), 'no-store');
      assert.equal(response.headers.get('referrer-policy'), 'no-referrer');
      const policy = response.headers.get('content-security-policy') ?? '';
      assert.match(policy, /frame-ancestors 'none'/);
      // Browsers apply form-action to the decision's redirect, which leads to the client's origin.
      assert.doesNotMatch(policy, /form-action/);
      const html = await response.text();
      assert.deepEqual([...html.matchAll(/type="hidden" name="([^"]+)"/g)].map(match => match[1]), ['transaction_id', 'csrf_token']);
      return { transaction_id: hidden(html, 'transaction_id'), csrf_token: hidden(html, 'csrf_token') };
    },
    async decide(fields: Record<string, string>, session: string) {
      return fetch(base + '/decision', form(new URLSearchParams(fields), session));
    },
    async close() {
      await new Promise<void>((resolve, reject) => listener.close(error => error ? reject(error) : resolve()));
      await demo.authorizationServer.close();
    },
  };
}

test('HTTP browser login, session-bound consent and public PKCE exchange preserve state and subject', async () => {
  const app = await fixture();
  try {
    const session = await app.login();
    const challenge = await app.consent(session.authenticated, session.location!);
    const approved = await app.decide({ ...challenge, decision: 'approve' }, session.authenticated);
    assert.equal(approved.status, 302);
    assert.equal(approved.headers.get('referrer-policy'), 'no-referrer');
    const callback = new URL(approved.headers.get('location')!);
    assert.equal(callback.origin + callback.pathname, 'https://client.example/callback');
    assert.equal(callback.searchParams.get('registered'), 'kept');
    assert.equal(callback.searchParams.get('state'), state);
    const code = callback.searchParams.get('code');
    assert.ok(code);
    await approved.arrayBuffer();
    const input = new URLSearchParams({ grant_type: 'authorization_code', client_id: publicClient,
      code, code_verifier: verifier, redirect_uri: redirectUri });
    const issued = await fetch(app.base + '/token', form(input));
    assert.equal(issued.status, 200);
    const result = await issued.json() as { access_token: string; refresh_token?: string };
    assert.equal(typeof result.access_token, 'string');
    assert.equal(typeof result.refresh_token, 'string');
    const resource = await fetch(app.base + '/resource', { headers: { authorization: 'Bearer ' + result.access_token } });
    assert.equal(resource.status, 200);
    assert.deepEqual(await resource.json(), { message: 'Authorized', clientId: publicClient, subjectId: 'demo-user' });
    const replayed = await fetch(app.base + '/token', form(input));
    assert.equal(replayed.status, 400);
    assert.equal((await replayed.json() as { error: string }).error, 'invalid_grant');
    const revoked = await fetch(app.base + '/resource', { headers: { authorization: 'Bearer ' + result.access_token } });
    assert.equal(revoked.status, 401);
    await revoked.arrayBuffer();
    const revokedRefresh = await fetch(app.base + '/token', form(new URLSearchParams({
      grant_type: 'refresh_token', client_id: publicClient, refresh_token: result.refresh_token!,
    })));
    assert.equal(revokedRefresh.status, 400);
    assert.equal((await revokedRefresh.json() as { error: string }).error, 'invalid_grant');
  } finally { await app.close(); }
});

test('login rejects CSRF and incorrect credentials, then rotates and invalidates the anonymous session', async () => {
  const app = await fixture();
  try {
    const pending = await app.begin();
    for (const [csrfToken, candidate, status] of [
      ['wrong-csrf', password, 403], [pending.csrfToken, 'wrong-password', 401],
    ] as const) {
      const denied = await fetch(app.base + '/login', form(new URLSearchParams({ csrf_token: csrfToken, password: candidate }), pending.anonymous));
      assert.equal(denied.status, status);
      assert.equal(denied.headers.get('location'), null);
      await denied.arrayBuffer();
    }
    const accepted = await fetch(app.base + '/login', form(new URLSearchParams({ csrf_token: pending.csrfToken, password }), pending.anonymous));
    assert.equal(accepted.status, 303);
    assert.notEqual(cookie(accepted), pending.anonymous);
    await accepted.arrayBuffer();
    const stale = await fetch(app.base + '/decision', form(new URLSearchParams({ transaction_id: 'unknown', csrf_token: 'unknown', decision: 'approve' }), pending.anonymous));
    assert.equal(stale.status, 401);
    await stale.arrayBuffer();
  } finally { await app.close(); }
});

test('consent CSRF and authenticated session mismatches fail locally without consuming the real transaction', async () => {
  const app = await fixture();
  try {
    const first = await app.login();
    const challenge = await app.consent(first.authenticated);
    const second = await app.login();
    for (const [fields, session] of [
      [{ ...challenge, csrf_token: 'wrong', decision: 'approve' }, first.authenticated],
      [{ ...challenge, decision: 'approve' }, second.authenticated],
      [{ ...challenge, decision: 'approve', client_id: 'attacker' }, first.authenticated],
    ] as const) {
      const rejected = await app.decide(fields, session);
      assert.equal(rejected.status, 400);
      assert.equal(rejected.headers.get('location'), null);
      await rejected.arrayBuffer();
    }
    const approved = await app.decide({ ...challenge, decision: 'approve' }, first.authenticated);
    assert.equal(approved.status, 302);
    assert.ok(new URL(approved.headers.get('location')!).searchParams.get('code'));
    await approved.arrayBuffer();
  } finally { await app.close(); }
});

test('Express rejects non-UTF-8 consent forms before consuming the challenge', async () => {
  const app = await fixture();
  try {
    const session = await app.login();
    const challenge = await app.consent(session.authenticated);
    const fields = { ...challenge, decision: 'approve' };
    const rejected = await fetch(app.base + '/decision', {
      ...form(new URLSearchParams(fields)), headers: { cookie: session.authenticated,
        'content-type': 'application/x-www-form-urlencoded; charset=iso-8859-1' },
    });
    assert.equal(rejected.status, 400);
    assert.equal((await rejected.json() as { error: string }).error, 'invalid_request');
    const approved = await app.decide(fields, session.authenticated);
    assert.equal(approved.status, 302);
    await approved.arrayBuffer();
  } finally { await app.close(); }
});

test('login in one browser tab resumes its own authorization request', async () => {
  const app = await fixture();
  try {
    const firstQuery = authorizationQuery({ state: 'first' });
    const first = await app.begin(firstQuery);
    const secondQuery = authorizationQuery({ state: 'second' });
    const other = await fetch(app.base + '/authorize?' + secondQuery,
      { headers: { cookie: first.anonymous }, redirect: 'manual' });
    assert.equal(other.status, 303);
    const login = await fetch(app.base + other.headers.get('location'), { headers: { cookie: first.anonymous } });
    const secondCsrf = hidden(await login.text(), 'csrf_token');
    const firstResult = await fetch(app.base + '/login',
      form(new URLSearchParams({ csrf_token: first.csrfToken, password }), first.anonymous));
    assert.equal(firstResult.headers.get('location'), '/authorize?' + firstQuery);
    const authenticated = cookie(firstResult);
    const secondResult = await fetch(app.base + '/login',
      form(new URLSearchParams({ csrf_token: secondCsrf, password }), authenticated));
    assert.equal(secondResult.headers.get('location'), '/authorize?' + secondQuery);
    const replay = await fetch(app.base + '/login',
      form(new URLSearchParams({ csrf_token: first.csrfToken, password }), authenticated));
    assert.equal(replay.status, 403);
  } finally { await app.close(); }
});

test('HTTP denial preserves state, issues no code and cannot be replayed as approval', async () => {
  const app = await fixture();
  try {
    const session = await app.login();
    const challenge = await app.consent(session.authenticated);
    const denied = await app.decide({ ...challenge, decision: 'deny' }, session.authenticated);
    assert.equal(denied.status, 302);
    const callback = new URL(denied.headers.get('location')!);
    assert.equal(callback.searchParams.get('error'), 'access_denied');
    assert.equal(callback.searchParams.get('code'), null);
    assert.equal(callback.searchParams.get('state'), state);
    await denied.arrayBuffer();
    const replayed = await app.decide({ ...challenge, decision: 'approve' }, session.authenticated);
    assert.equal(replayed.status, 400);
    assert.equal(replayed.headers.get('location'), null);
    await replayed.arrayBuffer();
  } finally { await app.close(); }
});

test('authorization errors never redirect an authenticated browser to an unregistered URI', async () => {
  const app = await fixture();
  try {
    const session = await app.login();
    const rejected = await fetch(app.base + '/authorize?' + authorizationQuery({ redirect_uri: 'https://client.example.attacker.invalid/callback' }), {
      redirect: 'manual', headers: { cookie: session.authenticated },
    });
    assert.equal(rejected.status, 400);
    assert.equal(rejected.headers.get('location'), null);
    await rejected.arrayBuffer();
  } finally { await app.close(); }
});

test('authorization UI requires an explicit demo user password while Client Credentials remains available', async () => {
  const app = await fixture(false);
  try {
    const authorization = await fetch(app.base + '/authorize?' + authorizationQuery(), { redirect: 'manual' });
    assert.equal(authorization.status, 401);
    assert.match((await authorization.json() as { error_description: string }).error_description, /DEMO_USER_PASSWORD/);
    const issued = await fetch(app.base + '/token', {
      ...form(new URLSearchParams({ grant_type: 'client_credentials' })),
      headers: { 'content-type': 'application/x-www-form-urlencoded', authorization: 'Basic ' + Buffer.from('http-demo:http-secret').toString('base64') },
    });
    assert.equal(issued.status, 200);
    await issued.arrayBuffer();
  } finally { await app.close(); }
});
