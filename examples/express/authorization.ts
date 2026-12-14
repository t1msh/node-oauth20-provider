import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import express from 'express';
import type { Express, Request, RequestHandler, Response } from 'express';
import type { AuthorizationIdentity, ConsentChallenge } from 'oauth20-provider';
import type { createExpressMiddleware } from 'oauth20-provider/express';

const cookieName = 'oauth_demo_sid';
const sessionLifetime = 600_000;
const maxPendingLogins = 16;
interface PendingLogin {
  readonly query: string;
  readonly csrfToken: string;
  readonly expiresAt: number;
}
interface Session {
  readonly expiresAt: number;
  readonly subjectId?: string;
  readonly pending: Map<string, PendingLogin>;
}

function random(): string { return randomBytes(32).toString('base64url'); }
function equal(first: string, second: string): boolean {
  return timingSafeEqual(createHash('sha256').update(first).digest(), createHash('sha256').update(second).digest());
}
function findAttempt(session: Session, csrf: string): [string, PendingLogin] | undefined {
  for (const entry of session.pending) {
    const attempt = entry[1];
    if (attempt.expiresAt > Date.now() && equal(csrf, attempt.csrfToken)) return entry;
  }
  return undefined;
}
function escape(value: string): string {
  const entities: Record<string, string> = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' };
  return value.replace(/[&<>"']/g, character => entities[character]!);
}
function privateResponse(response: Response): void {
  response.set({ 'Cache-Control': 'no-store', Pragma: 'no-cache', 'Referrer-Policy': 'no-referrer',
    'X-Content-Type-Options': 'nosniff' });
  // Login errors can redirect directly to the client. Keep the consent adapter's CSP when present.
  if (!response.hasHeader('Content-Security-Policy')) {
    response.set('Content-Security-Policy', "default-src 'none'; frame-ancestors 'none'; base-uri 'none'");
  }
}
function failure(response: Response, status: number, description: string): void {
  privateResponse(response);
  response.status(status).json({ error: 'access_denied', error_description: description });
}
function page(response: Response, title: string, contents: string): void {
  privateResponse(response);
  response.type('html').send(`<!doctype html><html lang="en"><meta charset="utf-8"><title>${escape(title)}</title><main><h1>${escape(title)}</h1>${contents}</main></html>`);
}

/** Host-owned demonstration login/session UI; not part of the OAuth protocol core. */
export function installAuthorizationExample(
  app: Express,
  oauth: ReturnType<typeof createExpressMiddleware>,
  userPassword: string | undefined,
): { close(): void } {
  const sessions = new Map<string, Session>();
  const expectedPassword = !userPassword ? undefined : createHash('sha256').update(userPassword).digest();
  function readSession(request: Request): { id: string; session: Session } | null {
    const matches = (request.headers.cookie ?? '').split(';').map(item => item.trim())
      .filter(item => item.startsWith(cookieName + '='));
    if (matches.length !== 1) return null;
    const id = matches[0]!.slice(cookieName.length + 1);
    if (!/^[A-Za-z0-9_-]{43}$/.test(id)) return null;
    const session = sessions.get(id);
    if (!session) return null;
    if (session.expiresAt <= Date.now()) { sessions.delete(id); return null; }
    return { id, session };
  }
  function setCookie(request: Request, response: Response, id: string): void {
    response.cookie(cookieName, id, {
      httpOnly: true, sameSite: 'lax', secure: request.secure,
      path: '/', maxAge: sessionLifetime,
    });
  }
  function newSession(request: Request, response: Response, subjectId?: string, pending = new Map<string, PendingLogin>()) {
    for (const [id, session] of sessions) if (session.expiresAt <= Date.now()) sessions.delete(id);
    if (sessions.size >= 1000) { failure(response, 503, 'Demo session capacity reached'); return null; }
    const id = random();
    const session: Session = { pending, expiresAt: Date.now() + sessionLifetime,
      ...(subjectId === undefined ? {} : { subjectId }) };
    sessions.set(id, session);
    setCookie(request, response, id);
    return { id, session };
  }
  function configured(response: Response): boolean {
    if (expectedPassword !== undefined) return true;
    failure(response, 401, 'Set DEMO_USER_PASSWORD to enable the demonstration login and authorization routes');
    return false;
  }
  const requireLogin: RequestHandler = (request, response, next) => {
    if (!configured(response)) return;
    if (request.method !== 'GET') { next(); return; }
    const queryIndex = request.originalUrl.indexOf('?');
    const query = queryIndex < 0 ? '' : request.originalUrl.slice(queryIndex + 1);
    if (Buffer.byteLength(query) > 16_384) { failure(response, 400, 'Authorization request is too large'); return; }
    const current = readSession(request);
    if (current?.session.subjectId !== undefined) { next(); return; }
    const pending = current ?? newSession(request, response);
    if (!pending) return;
    const attempts = pending.session.pending;
    for (const [id, attempt] of attempts) if (attempt.expiresAt <= Date.now()) attempts.delete(id);
    if (attempts.size >= maxPendingLogins) { failure(response, 429, 'Too many pending logins'); return; }
    const attemptId = random();
    attempts.set(attemptId, { query, csrfToken: random(), expiresAt: pending.session.expiresAt });
    privateResponse(response);
    response.redirect(303, '/login?attempt=' + attemptId);
  };
  async function getIdentity(request: Request): Promise<AuthorizationIdentity | null> {
    const current = readSession(request);
    return current?.session.subjectId === undefined ? null : {
      subjectId: current.session.subjectId, sessionId: current.id,
    };
  }
  function renderConsent(challenge: ConsentChallenge, _request: Request, response: Response): void {
    page(response, 'Authorize access', `<p>Client: <strong>${escape(challenge.clientId)}</strong></p>
<p>Resource: ${escape(challenge.resource)}</p><p>Permissions: ${escape(challenge.scopes.join(' '))}</p>
<form method="post" action="/decision">
<input type="hidden" name="transaction_id" value="${escape(challenge.transactionId)}">
<input type="hidden" name="csrf_token" value="${escape(challenge.csrfToken)}">
<button name="decision" value="approve">Allow</button>
<button name="decision" value="deny">Deny</button></form>`);
  }

  app.get('/login', (request, response) => {
    if (!configured(response)) return;
    const current = readSession(request);
    const key = request.query.attempt;
    const pending = typeof key === 'string' ? current?.session.pending.get(key) : undefined;
    if (!pending || pending.expiresAt <= Date.now()) { failure(response, 400, 'Unknown login attempt'); return; }
    page(response, 'Demo login', `<form method="post" action="/login">
<input type="hidden" name="csrf_token" value="${escape(pending.csrfToken)}">
<label>Password <input type="password" name="password" autocomplete="current-password" required></label>
<button type="submit">Sign in</button></form>`);
  });
  const parseLogin = express.text({ type: 'application/x-www-form-urlencoded', limit: '8kb' });
  app.post('/login', (request, response) => {
    if (!configured(response)) return;
    parseLogin(request, response, (error?: unknown) => {
      if (error) { failure(response, 400, 'Invalid login request'); return; }
      if (typeof request.body !== 'string') { failure(response, 400, 'Invalid login request'); return; }
      try { decodeURIComponent(request.body.replace(/\+/g, ' ')); } catch { failure(response, 400, 'Invalid login request'); return; }
      const params = new URLSearchParams(request.body);
      const keys = [...params.keys()];
      if (keys.length !== new Set(keys).size || keys.some(key => !['csrf_token', 'password'].includes(key))) {
        failure(response, 400, 'Invalid login request'); return;
      }
      const current = readSession(request);
      const csrf = params.get('csrf_token');
      if (!current || !csrf) { failure(response, 403, 'Login CSRF validation failed'); return; }
      const attempts = current.session.pending;
      const match = findAttempt(current.session, csrf);
      if (!match) { failure(response, 403, 'Login CSRF validation failed'); return; }
      const password = params.get('password');
      if (password === null || !timingSafeEqual(createHash('sha256').update(password).digest(), expectedPassword!)) {
        failure(response, 401, 'Invalid demonstration credentials'); return;
      }
      const [attemptId, { query }] = match;
      attempts.delete(attemptId);
      // Rotate once on sign-in. Other tabs keep their own one-time attempts in the new session.
      if (!current.session.subjectId) {
        sessions.delete(current.id);
        if (!newSession(request, response, 'demo-user', attempts)) return;
      }
      privateResponse(response);
      // Only a fixed local route can be resumed; no client-provided backUrl.
      response.redirect(303, '/authorize' + (query ? '?' + query : ''));
    });
  });
  app.all('/authorize', requireLogin, oauth.authorization({ getIdentity, renderConsent }));
  app.all('/decision', (request, response, next) => configured(response) ? next() : undefined,
    oauth.decision({ getIdentity }));
  app.get('/callback', (request, response) => {
    privateResponse(response);
    const params = new URLSearchParams(request.originalUrl.split('?')[1] ?? '');
    // Manual client demo: the actual OAuth client must validate state itself.
    response.json({ code: params.get('code'), state: params.get('state'), error: params.get('error'),
      ...(params.has('iss') ? { iss: params.get('iss') } : {}) });
  });
  return { close() { sessions.clear(); } };
}
