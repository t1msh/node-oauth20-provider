import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { createAuthorizationServer } from '../../src/index.ts';
import type {
  AuditEvent, AuthorizationServer, Client, HttpResponse, ManagedRefreshTokenStore, RefreshTokenServerOptions, TokenRequest,
} from '../../src/index.ts';
import { createMemoryStore } from '../../adapters/storage/memory/store.ts';

export const issuer = 'https://auth.example/org/';
export const resource = 'urn:demo:api';
export const identity = { subjectId: 'alice', sessionId: 'private-browser-session' };
export const redirect = 'https://client.example/cb?view=A%20B&%69ss=ignored&iss=old';
export const verifier = 'x'.repeat(43);

export function basic(id: string, secret = 'demo-secret'): string {
  return 'Basic ' + Buffer.from(id + ':' + secret).toString('base64');
}

export function post(fields: Record<string, string>, client?: string): TokenRequest {
  return {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded',
      ...(client ? { authorization: basic(client) } : {}) },
    body: new URLSearchParams(fields).toString(),
  };
}

type ManagedOptions = Extract<RefreshTokenServerOptions, { store: ManagedRefreshTokenStore }>;

export function fixture(overrides: Partial<ManagedOptions> = {}) {
  const events: AuditEvent[] = [];
  let now = 1_800_000_000_000;
  const core = createAuthorizationServer({
    issuer, resource, store: createMemoryStore(), authorization: {}, refresh: {},
    revocation: true, introspection: { clientIds: ['api'] },
    clock() { return now; },
    clients: { async findClient(id, context): Promise<Client | null> {
      if (!['api', 'owner', 'other', 'browser'].includes(id)) return null;
      const browser = id === 'browser';
      return { id, type: browser ? 'public' : 'confidential',
        ...(context.tenantId === undefined ? {} : { tenantId: context.tenantId }),
        scopes: ['read', 'write'], defaultScopes: ['read'], redirectUris: [redirect],
        grantTypes: browser ? ['authorization_code', 'refresh_token'] : ['client_credentials'],
        authenticationMethods: browser ? ['none'] : ['client_secret_basic', 'client_secret_post'] };
    } },
    async authenticateClient(_client, secret) { return secret === 'demo-secret'; },
    logger: { event(event) { events.push(event); } },
    ...overrides,
  });
  return { core, events, advance(ms: number) { now += ms; } };
}

export function browserQuery() {
  return new URLSearchParams({ client_id: 'browser', response_type: 'code', redirect_uri: redirect,
    code_challenge_method: 'S256', code_challenge: createHash('sha256').update(verifier).digest('base64url'),
    state: 'original + state', scope: 'read write' }).toString();
}

export async function begin(core: AuthorizationServer) {
  const challenge = await core.authorize({ identity, query: browserQuery() });
  assert.ok('kind' in challenge);
  return { identity, body: new URLSearchParams({ transaction_id: challenge.transactionId,
    csrf_token: challenge.csrfToken, decision: 'approve' }).toString() };
}

export async function codeRequest(core: AuthorizationServer) {
  const result = await core.decide(await begin(core));
  const code = new URL(result.headers.Location!).searchParams.get('code');
  assert.ok(code);
  return post({ grant_type: 'authorization_code', client_id: 'browser',
    redirect_uri: redirect, code_verifier: verifier, code });
}

export function pair(result: HttpResponse) {
  assert.equal(result.status, 200);
  const { access_token, refresh_token } = result.body;
  assert.ok(typeof access_token === 'string' && typeof refresh_token === 'string');
  return { access: access_token, refresh: refresh_token };
}

export function rotate(token: string): TokenRequest {
  return post({ client_id: 'browser', grant_type: 'refresh_token', refresh_token: token });
}
