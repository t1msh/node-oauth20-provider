import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, randomUUID, sign } from 'node:crypto';
import { createAuthorizationServer } from '../../src/index.ts';
import type { AuthorizationServer, Client, ExtensionStore, ManagedRefreshTokenStore, TokenRequest } from '../../src/index.ts';
import { browserQuery, identity, issuer, post, redirect, resource, rotate, verifier } from './management.ts';

export const deviceGrant = 'urn:ietf:params:oauth:grant-type:device_code';
export const second = 'https://api.example/orders';
export const verificationUri = 'https://auth.example/activate';
export const tokenUrl = issuer + 'token';
export const apiUrl = 'https://api.example/orders/42';

export function clients(id: string): Client | null {
  if (!['browser', 'owner', 'other', 'api'].includes(id)) return null;
  const isPublic = id === 'browser' || id === 'other';
  return { id, type: isPublic ? 'public' : 'confidential',
    grantTypes: isPublic ? ['authorization_code', 'refresh_token', deviceGrant] : ['client_credentials', deviceGrant],
    authenticationMethods: isPublic ? ['none'] : ['client_secret_basic'], redirectUris: [redirect],
    resources: id === 'other' ? [resource] : [resource, second], scopes: ['read', 'write'], defaultScopes: ['read'] };
}

export function extended(store: ManagedRefreshTokenStore & ExtensionStore, clock = Date.now, required = false) {
  return createAuthorizationServer({ issuer, resource, resources: [second], store, clock, authorization: {},
    refresh: {}, dpop: { required }, device: { verificationUri }, revocation: true, introspection: { clientIds: ['api'] },
    clients: { async findClient(id, context) {
      const client = clients(id);
      if (client && context.tenantId) return { ...client, tenantId: context.tenantId };
      return client;
    } },
    async authenticateClient(_client, candidate) { return candidate === 'demo-secret'; },
  });
}

export function sha(value: string): string {
  return createHash('sha256').update(value).digest('base64url');
}

export function signer() {
  const keys = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const { crv, kty, x, y } = keys.publicKey.export({ format: 'jwk' });
  const jwk = { crv, kty, x, y };
  const jkt = sha(JSON.stringify(jwk));
  function proof(claims = {}, extra = {}) {
    const header = { typ: 'dpop+jwt', alg: 'ES256', jwk, ...extra };
    const payload = { jti: randomUUID(), iat: Math.floor(Date.now() / 1000), htm: 'POST', htu: tokenUrl, ...claims };
    const value = Buffer.from(JSON.stringify(header)).toString('base64url') + '.'
      + Buffer.from(JSON.stringify(payload)).toString('base64url');
    return value + '.' + sign('sha256', Buffer.from(value), {
      key: keys.privateKey, dsaEncoding: 'ieee-p1363',
    }).toString('base64url');
  }
  return { jkt, proof, jwk };
}

export function signed(request: TokenRequest, proof: string): TokenRequest {
  return { ...request, headers: { ...request.headers, DPoP: proof } };
}

export async function exchange(core: AuthorizationServer, query: string) {
  const preview = await core.authorize({ identity, query: browserQuery() + query });
  assert.ok('kind' in preview);
  const approved = await core.decide({ identity, body: new URLSearchParams({ transaction_id: preview.transactionId,
    csrf_token: preview.csrfToken, decision: 'approve' }).toString() });
  assert.equal(approved.status, 302);
  const code = new URL(approved.headers.Location!).searchParams.get('code');
  assert.ok(code);
  const request = post({ grant_type: 'authorization_code', client_id: 'browser', code,
    redirect_uri: redirect, code_verifier: verifier });
  return { preview, request };
}

export async function start(core: AuthorizationServer) {
  const result = await core.deviceAuthorization(post({ client_id: 'browser', resource: second, scope: 'read' }));
  assert.equal(result.status, 200);
  const { user_code: userCode, device_code: deviceCode } = result.body;
  assert.ok(typeof userCode === 'string' && typeof deviceCode === 'string');
  assert.equal(result.body.verification_uri, verificationUri);
  assert.equal(result.body.verification_uri_complete, verificationUri + '?user_code=' + userCode);
  assert.equal(result.body.interval, 5);
  const poll = post({ grant_type: deviceGrant, device_code: deviceCode, client_id: 'browser' });
  return { userCode, deviceCode, poll };
}

export async function decision(core: AuthorizationServer, userCode: string) {
  const result = await core.verifyDevice({ identity, userCode: userCode.toLowerCase().replace('-', ' ') });
  assert.equal(result.status, 200);
  assert.equal(result.body.client_id, 'browser');
  assert.equal(result.body.resource, second);
  assert.ok(typeof result.body.confirmation === 'string');
  return { identity, userCode, confirmation: result.body.confirmation, decision: 'approve' as const };
}

/** Run against two independent connections and also with an isolated local store. */
export async function sharedExtensions(first: AuthorizationServer, other: AuthorizationServer) {
  const key = signer();
  const { poll, userCode } = await start(first);
  const approval = await decision(other, userCode);
  const approvals = await Promise.all([first.decideDevice(approval), other.decideDevice(approval)]);
  assert.deepEqual(approvals.map(item => item.status).sort(), [200, 400]);
  const attempts = await Promise.all([first.token(signed(poll, key.proof())), other.token(signed(poll, key.proof()))]);
  assert.deepEqual(attempts.map(item => item.status).sort(), [200, 400]);
  const issued = attempts.find(item => item.status === 200)!.body;
  assert.equal(issued.token_type, 'DPoP');
  assert.ok(typeof issued.access_token === 'string' && typeof issued.refresh_token === 'string');
  const auth = { headers: { authorization: 'DPoP ' + issued.access_token, dpop: key.proof({
    ath: sha(issued.access_token), htm: 'GET', htu: apiUrl,
  }) }, url: apiUrl, method: 'GET', resource: second };
  const results = await Promise.allSettled([first.authenticate(auth), other.authenticate(auth)]);
  assert.deepEqual(results.map(item => item.status).sort(), ['fulfilled', 'rejected']);
  const refresh = rotate(issued.refresh_token);
  assert.equal((await other.token(signed(refresh, signer().proof()))).body.error, 'invalid_grant');
  assert.equal((await first.token(signed(refresh, key.proof()))).status, 200);

  const multi = await exchange(first, '&resource=' + resource + '&resource=' + second);
  assert.deepEqual(multi.preview.resources, [resource, second]);
  const pair = await other.token({ ...multi.request, body: multi.request.body + '&resource=' + second });
  assert.equal(pair.status, 200);
  assert.ok(typeof pair.body.refresh_token === 'string');
  const change = rotate(pair.body.refresh_token);
  const updated = await first.token({ ...change, body: change.body + '&resource=' + resource });
  assert.equal(updated.status, 200);
  const context = await other.authenticate({ headers: { authorization: 'Bearer ' + updated.body.access_token } });
  assert.equal(context.resource, resource);
}
