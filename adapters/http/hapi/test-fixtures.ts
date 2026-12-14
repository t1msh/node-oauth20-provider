import Hapi from '@hapi/hapi';
import type { Request, ServerInjectOptions, ServerInjectResponse } from '@hapi/hapi';
import { createHash } from 'node:crypto';
import { request as httpRequest } from 'node:http';
import { connect } from 'node:net';
import { createAuthorizationServer } from '../../../src/index.ts';
import type { RefreshTokenServerOptions, Client, ConsentChallenge, RequestContext } from '../../../src/index.ts';
import { createMemoryStore } from '../../storage/memory/store.ts';
import { createHapiAdapter } from './index.ts';
import type { HapiAdapterOptions, HapiAuthorizationOptions, HapiOAuthAppState } from './index.ts';

export const INITIAL_TIME = 1_700_000_000_000;
export const REDIRECT_URI = 'https://client.example/callback?existing=keep';
export const VERIFIER = 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk';
export const CHALLENGE = createHash('sha256').update(VERIFIER).digest('base64url');
export const IDENTITY = { subjectId: 'alice', sessionId: 'host-session-for-alice' };
export const CLIENT: Client = {
  id: 'client', type: 'confidential', grantTypes: ['client_credentials', 'authorization_code', 'refresh_token'],
  authenticationMethods: ['client_secret_basic', 'client_secret_post'], scopes: ['read', 'write'],
  defaultScopes: ['read'], redirectUris: [REDIRECT_URI],
};
export const PUBLIC_CLIENT: Client = { ...CLIENT, id: 'public', type: 'public',
  grantTypes: ['authorization_code', 'refresh_token'], authenticationMethods: ['none'] };
export const BASIC = 'Basic ' + Buffer.from('client:secret').toString('base64');
export const FORM_HEADERS = { 'content-type': 'application/x-www-form-urlencoded' };

interface FixtureOptions {
  readonly core?: Partial<RefreshTokenServerOptions>;
  readonly adapter?: HapiAdapterOptions;
  readonly getIdentity?: HapiAuthorizationOptions['getIdentity'];
  readonly renderConsent?: HapiAuthorizationOptions['renderConsent'];
}

interface FixtureResponse extends ServerInjectResponse {
  readonly applicationResult: unknown;
}

export function fixture(options: FixtureOptions = {}) {
  let time = INITIAL_TIME;
  const store = createMemoryStore();
  const core = createAuthorizationServer({ store, resource: 'urn:example:api', clock: readTime,
    clients: { findClient }, authenticateClient, authorization: {}, refresh: {}, ...options.core });
  const native = Hapi.server({ host: '127.0.0.1', port: 0 });
  const captured = new Map<string, { request: Request; source: unknown }>();
  let nextInjection = 0;
  native.ext('onPreResponse', captureApplicationResponse);
  const oauth = createHapiAdapter(core, options.adapter);
  native.route(oauth.token());
  native.route(oauth.authorization({ getIdentity: options.getIdentity ?? getIdentity,
    renderConsent: options.renderConsent ?? renderConsent }));
  native.route(oauth.decision({ getIdentity: options.getIdentity ?? getIdentity }));
  native.route({ method: 'GET', path: '/resource', options: { auth: false, pre: [oauth.bearer({ scopes: ['read'] })] },
    handler(request) { return (request.app as HapiOAuthAppState).oauth!; } });
  native.route({ method: 'GET', path: '/write', options: { auth: false, pre: [oauth.bearer({ scopes: ['write'] })] },
    handler(request) { return (request.app as HapiOAuthAppState).oauth!; } });
  native.route({ method: 'GET', path: '/other-resource', options: { auth: false,
    pre: [oauth.bearer({ resource: 'urn:another-api' })] }, handler() { return 'unreachable'; } });

  function readTime() { return time; }
  async function findClient(id: string, context: RequestContext) {
    const client = id === CLIENT.id ? CLIENT : id === PUBLIC_CLIENT.id ? PUBLIC_CLIENT : null;
    return client && { ...client, ...(context.tenantId === undefined ? {} : { tenantId: context.tenantId }) };
  }
  async function authenticateClient(_client: Client, secret: string) { return secret === 'secret'; }
  function getIdentity() { return IDENTITY; }
  function renderConsent(challenge: ConsentChallenge) { return challenge; }
  function setTime(value: number) { time = value; }
  async function close() { await native.stop(); await core.close(); }
  function captureApplicationResponse(request: Request, h: import('@hapi/hapi').ResponseToolkit) {
    const id = request.headers['x-fixture-injection'];
    if (typeof id === 'string') {
      const response = request.response;
      captured.set(id, { request, source: 'source' in response ? response.source : undefined });
    }
    return h.continue;
  }
  async function inject(input: string | ServerInjectOptions): Promise<FixtureResponse> {
    const options = typeof input === 'string' ? { url: input } : input;
    const id = String(++nextInjection);
    const result = await native.inject({ ...options, headers: { ...options.headers, 'x-fixture-injection': id } });
    const capture = captured.get(id);
    captured.delete(id);
    if (!capture) throw new Error('Hapi response capture was not called');
    // Bun's plain Hapi+Shot result omits request and body bytes. Capture only
    // application state; serialized bytes remain exclusively real-HTTP assertions.
    return { ...result, request: capture.request, applicationResult: capture.source };
  }
  return { native, inject, core, oauth, store, setTime, close };
}

export function tokenInput(body = 'grant_type=client_credentials&scope=read'): ServerInjectOptions {
  return { method: 'POST', url: '/token', headers: { ...FORM_HEADERS, authorization: BASIC }, payload: body };
}

export function authorizationUrl(values: Record<string, string> = {}): string {
  return '/authorize?' + new URLSearchParams({ response_type: 'code', client_id: PUBLIC_CLIENT.id,
    redirect_uri: REDIRECT_URI, code_challenge_method: 'S256', code_challenge: CHALLENGE,
    scope: 'read', state: 'state +/%', ...values }).toString();
}

export function decisionBody(challenge: ConsentChallenge, decision = 'approve'): string {
  return new URLSearchParams({ transaction_id: challenge.transactionId, csrf_token: challenge.csrfToken, decision }).toString();
}

export interface WireResponse {
  readonly statusCode: number;
  readonly headers: import('node:http').IncomingHttpHeaders;
  readonly payload: string;
}

export function realRequest(base: string, path: string, method = 'GET', body?: string,
  headers: import('node:http').OutgoingHttpHeaders | readonly string[] = {},
): Promise<WireResponse> {
  return new Promise(send);
  function send(resolve: (response: WireResponse) => void, reject: (error: Error) => void) {
    const outgoing = httpRequest(new URL(path, base), { method, headers }, received);
    outgoing.on('error', reject);
    outgoing.end(body);
    function received(incoming: import('node:http').IncomingMessage) {
      const chunks: Buffer[] = [];
      incoming.on('data', collect);
      incoming.on('end', completed);
      incoming.on('error', reject);
      function collect(chunk: Buffer) { chunks.push(chunk); }
      function completed() { resolve({ statusCode: incoming.statusCode!, headers: incoming.headers,
        payload: Buffer.concat(chunks).toString('utf8') }); }
    }
  }
}

export function json(response: { readonly payload: string; readonly applicationResult?: unknown }): Record<string, unknown> {
  // Plain Hapi+Shot also loses injected payload/result bytes on Bun 1.3.10.
  // Inspect Hapi's application result here; real HTTP tests verify serialization.
  const native = response.applicationResult;
  if (!response.payload && process.versions.bun && native && typeof native === 'object') return native as Record<string, unknown>;
  return JSON.parse(response.payload) as Record<string, unknown>;
}

/** Raw TCP avoids an HTTP client's own duplicate-header normalization. */
export function duplicateAuthorizationRequest(base: string): Promise<WireResponse> {
  const url = new URL(base);
  const body = 'grant_type=client_credentials';
  return new Promise(send);
  function send(resolve: (response: WireResponse) => void, reject: (error: Error) => void) {
    const chunks: Buffer[] = [];
    const socket = connect({ host: url.hostname, port: Number(url.port) }, connected);
    socket.on('data', collect);
    socket.on('error', reject);
    socket.on('end', completed);
    function collect(chunk: Buffer) { chunks.push(chunk); }
    function connected() {
      socket.write(['POST /token HTTP/1.1', 'Host: ' + url.host, 'Connection: close',
        'Content-Type: application/x-www-form-urlencoded', 'Content-Length: ' + Buffer.byteLength(body),
        'Authorization: ' + BASIC, 'Authorization: ' + BASIC, '', body].join('\r\n'));
    }
    function completed() {
      const raw = Buffer.concat(chunks).toString('utf8');
      const boundary = raw.indexOf('\r\n\r\n');
      const lines = raw.slice(0, boundary).split('\r\n');
      const statusCode = Number(lines.shift()?.split(' ')[1]);
      const headers: import('node:http').IncomingHttpHeaders = {};
      for (const line of lines) {
        const index = line.indexOf(':');
        headers[line.slice(0, index).toLowerCase()] = line.slice(index + 1).trim();
      }
      resolve({ statusCode, headers, payload: raw.slice(boundary + 4) });
    }
  }
}

export function contextFromApp(request: Request): RequestContext {
  const app = request.app as { tenantId?: string; attributes?: RequestContext['attributes'] };
  return { ...(app.tenantId === undefined ? {} : { tenantId: app.tenantId }),
    ...(app.attributes === undefined ? {} : { attributes: app.attributes }) };
}

export function deferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (error: unknown) => void;
  const promise = new Promise<T>(create);
  function create(accept: (value: T) => void, decline: (error: unknown) => void) { resolve = accept; reject = decline; }
  return { promise, resolve, reject };
}

export function delay(milliseconds: number): Promise<void> { return new Promise(resolve => setTimeout(resolve, milliseconds)); }

/** Bound test waits independently of the adapter deadline, including after releasing a write. */
export async function within<T>(stage: Promise<T>, name: string, timeoutMs = 2_000): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const deadline = new Promise<never>(function start(_resolve, reject) {
    timer = setTimeout(function expired() { reject(new Error('Timed out waiting for ' + name)); }, timeoutMs);
  });
  try { return await Promise.race([stage, deadline]); }
  finally { clearTimeout(timer); }
}

/** Report an early response or request failure immediately while waiting for a hook. */
export function waitForStage<T>(stage: Promise<T>, request: Promise<unknown>, name: string,
  timeoutMs?: number): Promise<T> {
  function ended(): never { throw new Error('Request ended before ' + name); }
  return within(Promise.race([stage, request.then(ended)]), name, timeoutMs);
}
