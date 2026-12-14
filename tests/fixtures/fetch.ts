import assert from 'node:assert/strict';
import { createFetchAdapter } from '../../adapters/http/fetch/index.ts';
import type { ConsentChallenge, ManagedRefreshTokenStore } from '../../src/index.ts';
import { basic, browserQuery, fixture, identity, issuer, redirect, resource, verifier } from './management.ts';

export const form = 'application/x-www-form-urlencoded';

export function request(path: string, body: string, client?: string): Request {
  return new Request(new URL(path, issuer), { method: 'POST', body,
    headers: { 'content-type': form, ...(client ? { authorization: basic(client) } : {}) } });
}

/** Exercise the same wire contract across local and external stores. */
export async function fetchFlow(store: ManagedRefreshTokenStore): Promise<void> {
  const { core } = fixture({ store, clock: Date.now });
  const oauth = createFetchAdapter(core, {
    getContext() { return { tenantId: 'company' }; },
    authorization: {
      decisionPath: '/org/approve',
      getIdentity() { return identity; },
      renderConsent(challenge) { return Response.json(challenge); },
    },
  });
  const submit = oauth.fetch;
  try {
    const start = await submit(new Request(issuer + 'authorize?' + browserQuery()));
    assert.equal(start.status, 200);
    assert.equal(start.headers.get('cache-control'), 'no-store');
    assert.match(start.headers.get('content-security-policy')!, /frame-ancestors 'none'/);
    // form-action would block the decision's redirect to a client on another origin.
    assert.doesNotMatch(start.headers.get('content-security-policy')!, /form-action/);
    const consent = await start.json() as ConsentChallenge;
    assert.equal(consent.kind, 'consent');
    const decision = new URLSearchParams({ transaction_id: consent.transactionId,
      csrf_token: consent.csrfToken, decision: 'approve' }).toString();
    assert.equal((await submit(request('approve', decision + '&decision=deny'))).status, 400);
    const approved = await submit(request('approve', decision));
    assert.equal(approved.status, 302);
    const target = new URL(approved.headers.get('location')!);
    assert.equal(target.searchParams.get('iss'), issuer);
    const exchange = new URLSearchParams({ grant_type: 'authorization_code', client_id: 'browser',
      redirect_uri: redirect, code_verifier: verifier, code: target.searchParams.get('code')! });
    const issued = await submit(request('token', exchange.toString()));
    assert.equal(issued.status, 200);
    const pair = await issued.json() as { refresh_token: string };
    const rotated = await submit(request('token', new URLSearchParams({ grant_type: 'refresh_token',
      client_id: 'browser', refresh_token: pair.refresh_token, scope: 'read' }).toString()));
    assert.equal(rotated.status, 200);
    const next = await rotated.json() as { refresh_token: string; access_token: string };
    assert.notEqual(next.refresh_token, pair.refresh_token);
    const protectedRequest = new Request(issuer + 'orders', { headers: { authorization: 'Bearer ' + next.access_token } });
    const auth = await oauth.authenticate(protectedRequest, { resource, scopes: ['read'] });
    assert.ok(!(auth instanceof Response));
    assert.equal(auth.tenantId, 'company');
    assert.equal(auth.subjectId, identity.subjectId);
    assert.ok(Object.isFrozen(auth.scopes));
    const forbidden = await oauth.authenticate(protectedRequest, { scopes: ['write'] });
    assert.ok(forbidden instanceof Response && forbidden.status === 403);
    const tokenBody = 'token=' + encodeURIComponent(next.refresh_token);
    const introspection = await submit(request('introspect', tokenBody, 'api'));
    assert.equal((await introspection.json() as { active: boolean }).active, true);
    assert.equal((await submit(request('revoke', tokenBody + '&client_id=browser'))).status, 200);
    assert.deepEqual(await (await submit(request('introspect', tokenBody, 'api'))).json(), { active: false });
    const denied = await oauth.authenticate(protectedRequest);
    assert.ok(denied instanceof Response && denied.status === 401);
    assert.match(denied.headers.get('www-authenticate')!, /Bearer/);
  } finally { await core.close(); }
}
