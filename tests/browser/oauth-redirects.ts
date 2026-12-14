import assert from 'node:assert/strict';
import { once } from 'node:events';
import { createServer } from 'node:http';
import test from 'node:test';
import { chromium } from 'playwright';
import type { Browser } from 'playwright';
import { authorizationQuery, password, publicClient, startProvider, state, verifier } from '../fixtures/authorization-http.ts';

type Scenario = 'approve' | 'deny' | 'invalid_scope';

/** Use a real second origin. A redirect response alone cannot establish that the browser followed it. */
async function startClient() {
  const server = createServer(function callback(request, response) {
    const url = new URL(request.url!, 'http://127.0.0.1');
    const ok = request.method === 'GET' && url.pathname === '/callback';
    response.writeHead(ok ? 200 : 404, { 'Content-Type': 'text/plain', 'Cache-Control': 'no-store' });
    response.end(ok ? 'Client callback reached' : 'Unknown route');
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const address = server.address();
  assert.ok(address && typeof address !== 'string');
  const redirect = `http://127.0.0.1:${address.port}/callback?registered=kept`;
  async function close() {
    await new Promise<void>((resolve, reject) => server.close(error => error ? reject(error) : resolve()));
  }
  return { redirect, close };
}

async function checkRedirect(browser: Browser, base: string, redirect: string, scenario: Scenario): Promise<void> {
  // A fresh session exercises the login POST even if an earlier scenario already signed in.
  const page = await browser.newPage();
  page.setDefaultTimeout(5000);
  try {
    const query = authorizationQuery({ redirect_uri: redirect, scope: scenario === 'invalid_scope' ? 'unknown' : 'read' });
    await page.goto(base + '/authorize?' + query);
    await page.getByLabel('Password').fill(password);
    await page.getByRole('button', { name: 'Sign in' }).click();
    // An invalid scope redirects straight from login, without rendering consent.
    if (scenario !== 'invalid_scope') {
      await page.getByRole('button', { name: scenario === 'approve' ? 'Allow' : 'Deny' }).click();
    }
    const target = new URL(redirect);
    await page.waitForURL(function reachedClient(url) {
      return url.origin === target.origin && url.pathname === target.pathname;
    });
    assert.equal(await page.locator('body').innerText(), 'Client callback reached');
    const params = new URL(page.url()).searchParams;
    assert.equal(params.get('registered'), 'kept');
    assert.equal(params.get('state'), state);
    if (scenario !== 'approve') {
      assert.equal(params.get('error'), scenario === 'deny' ? 'access_denied' : 'invalid_scope');
      assert.equal(params.has('code'), false);
      return;
    }
    assert.equal(params.has('error'), false);
    const code = params.get('code');
    assert.ok(code);
    const result = await page.request.post(base + '/token', {
      form: { grant_type: 'authorization_code', client_id: publicClient, code, code_verifier: verifier, redirect_uri: redirect },
    });
    assert.equal(result.status(), 200);
    assert.equal(typeof (await result.json()).access_token, 'string');
  } finally { await page.close(); }
}

test('Chromium follows OAuth form redirects to a different origin', async function redirects(t) {
  const client = await startClient();
  t.after(client.close);
  const provider = await startProvider(client.redirect);
  t.after(provider.close);
  assert.notEqual(new URL(client.redirect).origin, provider.base);
  const browser = await chromium.launch();
  t.after(async function closeBrowser() { await browser.close(); });
  for (const scenario of ['approve', 'deny', 'invalid_scope'] as const) {
    await t.test(scenario, async function navigate() {
      await checkRedirect(browser, provider.base, client.redirect, scenario);
    });
  }
});
