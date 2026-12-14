# oauth20-provider

A TypeScript OAuth authorization server toolkit for Node.js and Bun.

The **1.0.0-rc.1 release candidate** supports
**Client Credentials** and **Authorization Code + PKCE S256**, with session-bound
consent, opaque access tokens and Bearer authentication for protected resources.
The server supports rotating refresh tokens, OAuth discovery, token revocation
and introspection. Optional [Device Flow, resource indicators and DPoP](#device-flow)
work with Memory, SQLite, PostgreSQL and Redis.
HTTP hosts can use Fetch, Express, Hapi or Fastify.
See the [repository release guide](https://github.com/t1msh/node-oauth20-provider/blob/master/RELEASE.md)
for the verification and publication process.

## Try the release candidate

Install the reviewed archive in a separate application. The archive includes
ES modules and TypeScript declarations. The core, Fetch, Memory and SQLite
work without extra packages on Node.js 24.12+ or Bun 1.3.10+.

```sh
npm install ./oauth20-provider-1.0.0-rc.1.tgz
# With Bun
bun add ./oauth20-provider-1.0.0-rc.1.tgz
```

```ts
import { createAuthorizationServer } from 'oauth20-provider';
import { createFetchAdapter } from 'oauth20-provider/fetch';
import { createMemoryStore } from 'oauth20-provider/memory';

const core = createAuthorizationServer({
  issuer: 'https://auth.example',
  resource: 'https://api.example',
  store: createMemoryStore(),
  clients: { async findClient() { return null; } },
  async authenticateClient() { return false; },
});
try {
  const oauth = createFetchAdapter(core);
  const result = await oauth.fetch(new Request('https://auth.example/.well-known/oauth-authorization-server'));
  console.log(await result.json());
} finally {
  await core.close();
}
```

This example serves public metadata and deliberately has no registered clients.
For token issuance and resource access see the [runnable Fetch example](examples/fetch/run.ts).
Choose a [framework](FRAMEWORKS.md) and [storage adapter](STORAGE.md) for your application.

## Run the example

In a source checkout, use Node.js **24.12+** and npm for the build.
Install Bun **1.3.10+** to run the Bun examples or the full test suite.

```sh
npm ci --ignore-scripts
npm run build
```

Start the TypeScript Express example with either runtime:

```sh
DEMO_CLIENT_ID=demo DEMO_CLIENT_SECRET=local-demo-secret npm run start:node
```

```sh
DEMO_CLIENT_ID=demo DEMO_CLIENT_SECRET=local-demo-secret npm run start:bun
```

The example listens on `127.0.0.1:3000`; set `PORT` to change it. Supply both
credentials explicitly. The credentials above are for this local demonstration.

In a second terminal, set the same demo credentials and request a token.

```sh
DEMO_CLIENT_ID=demo
DEMO_CLIENT_SECRET=local-demo-secret
curl --user "$DEMO_CLIENT_ID:$DEMO_CLIENT_SECRET" \
  --data 'grant_type=client_credentials&scope=read' \
  http://127.0.0.1:3000/token
```

Set `ACCESS_TOKEN` to the returned `access_token` in the same terminal,
then send a request to the protected resource.

```sh
curl --header "Authorization: Bearer $ACCESS_TOKEN" \
  http://127.0.0.1:3000/resource
```

Both runtimes can also execute the compiled example:

```sh
DEMO_CLIENT_ID=demo DEMO_CLIENT_SECRET=local-demo-secret node dist/examples/express/server.js
DEMO_CLIENT_ID=demo DEMO_CLIENT_SECRET=local-demo-secret bun dist/examples/express/server.js
```

The source example imports the public package API. The build places toolkit
modules in `dist/src/`, adapters in `dist/adapters/` and test helpers in `dist/testing/`, so build before
running it. Native TypeScript execution removes types; run `npm run typecheck`
separately. No runtime path aliases or TS loader are needed.

## Try Authorization Code + PKCE

Enable the host application's demonstration login:

```sh
DEMO_CLIENT_ID=demo DEMO_CLIENT_SECRET=local-demo-secret \
  DEMO_USER_PASSWORD=local-user-password npm run start:node
# Use npm run start:bun for Bun.
```

Generate a verifier, state and browser URL in another terminal. Keep the verifier
locally; only its SHA-256 challenge goes in the authorization URL:

```sh
node --input-type=module -e '
import { randomBytes, createHash } from "node:crypto";
const verifier = randomBytes(32).toString("base64url");
const state = randomBytes(16).toString("hex");
const query = new URLSearchParams({ response_type: "code", client_id: "demo-public",
  redirect_uri: "http://127.0.0.1:3000/callback", scope: "read", state,
  code_challenge_method: "S256",
  code_challenge: createHash("sha256").update(verifier).digest("base64url") });
console.log({ verifier, state, url: "http://127.0.0.1:3000/authorize?" + query });
'
```

Open the URL, sign in with `local-user-password`, and approve the displayed
permissions. The local `/callback` shows the code and state. **Check that the
returned state equals the generated state** before exchanging the code:

```sh
curl http://127.0.0.1:3000/token \
  --data-urlencode grant_type=authorization_code \
  --data-urlencode client_id=demo-public \
  --data-urlencode code=RETURNED_CODE \
  --data-urlencode redirect_uri=http://127.0.0.1:3000/callback \
  --data-urlencode code_verifier=SAVED_VERIFIER
```

Use the resulting access token on `/resource`; the response now includes
`subjectId: "demo-user"`. Each code can be exchanged once. Repeating an exchange
with the correct bindings and verifier returns `invalid_grant` and revokes the
previously issued token for that code's grant, including after the code TTL.
Wrong proofs cannot revoke somebody else's grant.

The public client is `demo-public`; the confidential client `demo` supports the
same flow with Basic authentication **and** PKCE. `DEMO_REDIRECT_URI` changes the
registered URI (default shown above); register the exact port when changing PORT.
The demonstration login tracks each tab's pending request with a separate
one-time attempt and CSRF token. It uses isolated in-memory sessions,
session-ID rotation and HttpOnly/SameSite cookies. A real application's login
and session policy belong to the host. The callback is a manual client aid;
applications must implement their own callback/state verification.

## Refresh tokens

Code-flow clients registered for `refresh_token` receive a refresh token when
the server enables `refresh: {}`. Client Credentials never issues refresh tokens.
The demo enables refresh for both code-flow clients:

```sh
curl http://127.0.0.1:3000/token \
  --data-urlencode grant_type=refresh_token \
  --data-urlencode client_id=demo-public \
  --data-urlencode refresh_token=YOUR_REFRESH_TOKEN \
  --data-urlencode scope=read
```

Every successful refresh returns a **new** `refresh_token`. Replace the previous
credential and serialize refresh requests in the client. Reuse of a consumed
token revokes the entire linked family, including newer refresh tokens and
access tokens. Other sessions for the same user/client remain independent.
Wrong-client, tenant or secret requests cannot revoke another family.
Confidential clients must authenticate with their registered method.

`refresh: { tokenTtl, familyTtl }` controls idle and absolute deadlines in seconds:
defaults are 7 and 30 days. A shorter family lifetime also caps the default idle
lifetime. Both must be positive integers. An explicit `tokenTtl` cannot
exceed `familyTtl`, and the family maximum is one year. Rotation extends idle
expiry only up to the original family deadline. Replayed consumed credentials
still identify their family after their own expiry.

The optional requested scope narrows the **new access token**. The rotated
refresh credential retains the original scopes; omission of scope inherits
those permissions rather than client defaults. Current client permissions and
`policy.authorizeRefreshToken` can further restrict access-token issuance.
This follows [RFC 6749 section 6](https://www.rfc-editor.org/rfc/rfc6749.html#section-6).

## Device Flow

Use the [device authorization grant](https://www.rfc-editor.org/rfc/rfc8628.html)
for a terminal or device whose user signs in on another browser. The following
configuration also enables rotating refresh tokens, two API audiences and DPoP.

```ts
const core = createAuthorizationServer({
  issuer: 'https://auth.example',
  resource: 'https://api.example/orders',
  resources: ['https://api.example/catalog'],
  device: { verificationUri: 'https://auth.example/activate', ttl: 600, interval: 5 },
  dpop: { required: true, maxAge: 60 },
  refresh: {},
  clients, authenticateClient, store,
});
```

Register `urn:ietf:params:oauth:grant-type:device_code` in the client's
`grantTypes`, and `refresh_token` if needed. Public clients use `none` and
send `client_id`. Confidential clients authenticate on both POST endpoints.

1. POST a form to `core.endpoints.deviceAuthorization` (default
   `/device_authorization` under the issuer path), optionally including
   `scope` and one `resource`. Keep `device_code` private. Show the user
   `verification_uri` and `user_code`. A QR code can also contain
   `verification_uri_complete`.
2. The application serves the HTTPS verification page. After login, pass the
   submitted code and trusted session to `core.verifyDevice({ userCode, identity })`.
   Check for HTTP 200 and show the code, client, target and scopes. Ask the user
   to compare the code with the one on their device. Opening a link never grants access.
3. On explicit confirmation, POST the review's `body.confirmation` to the host
   and call `core.decideDevice({ userCode, identity, confirmation, decision: 'approve' })`
   or use `'deny'`. The confirmation is tied to the same user and session.
   Pass the same trusted tenant context to both calls. Protect the host form
   against CSRF and [rate-limit code attempts](https://www.rfc-editor.org/rfc/rfc8628.html#section-5.1)
   across instances. Keep codes and confirmations out of logs.
4. Poll the token endpoint with the registered grant type and `device_code`.
   Respect `interval` (default five seconds) while receiving `authorization_pending`.
   On `slow_down`, increase the interval by five seconds for all further polls.
   Stop on success, denial, expiry or any other error. Issuance consumes the
   approved code once and stores the credentials atomically.

Device codes expire after 600 seconds by default (maximum 1800). The initial
interval is 1–60 seconds and must fit inside the lifetime. The optional
`policy.authorizeDevice` can reject or narrow permissions before issuance.
The [runnable example](examples/device/run.ts) simulates the browser separately
from the terminal. After building, run `node examples/device/run.ts` or
`bun examples/device/run.ts`.

## Resource indicators

`resource` is the default target. Configure additional absolute URIs in
`resources`, then list **all** permitted targets in each client's `resources`.
Without a client list, only the default is allowed. Identifiers are compared
exactly and may not contain fragments. [RFC 8707](https://www.rfc-editor.org/rfc/rfc8707.html)

The browser authorization query may repeat `resource` for distinct targets.
Display every entry in `challenge.resources ?? [challenge.resource]`.
Multi-resource approval always prompts and skips remembered consent. A policy
can inspect the full list in `input.resources` and the selected API in
`input.resource`. Device and Client Credentials requests select one API.

Each access token has **one audience**. Supply one `resource` at exchange
or refresh. Omission selects the sole approved target or the server default
if it is among several approved targets. A refresh family retains all approved
targets and can switch between them. The server checks the current registration
again. Unknown or unapproved targets fail with `invalid_target`. Set the
expected `resource` explicitly when authenticating for a secondary API.
An API that calls introspection must also list its permitted targets in
`Client.resources`. Omit the list for the default API only, or set `[]` to
allow no targets.

## DPoP

Enable `dpop: {}` with an HTTPS `issuer` to accept ES256 proofs. Use
`dpop: { required: true }` to require proofs globally or set
`requireDPoP: true` on a client to require them for that client's token requests.
The server advertises `dpop_signing_alg_values_supported` in metadata.
The [example signer](examples/device/proof.ts) generates a fresh proof for each request.

- Send a signed `DPoP` header at the public token URL. The client can additionally
  bind a PKCE code with `dpop_jkt` in the authorization request. A successful
  proof produces an opaque access token of type `DPoP`. Public clients must keep
  the same proof key when rotating a bound refresh token.
- Send `Authorization: DPoP <token>` plus a new proof with `ath` at the resource.
  Supply the real HTTP method and trusted public HTTPS URL to
  `core.authenticate({ headers, method, url, resource })`. For HTTP adapters,
  [configure publicOrigin](FRAMEWORKS.md#device-flow-and-dpop).
- Proof checks cover signature, public P-256 key, method, target without query
  or fragment, timestamp, unique identifier and access-token hash. A key and
  `jti` pair can be used once. The proof age limit defaults to 60 seconds
  (maximum 300), with five seconds of future clock skew. This profile uses
  timestamp and replay checks without server-issued nonces.

Introspection follows the current proof policy. Requiring DPoP makes earlier
Bearer access tokens inactive. Disabling DPoP makes bound tokens inactive.
An unbound refresh token can still be exchanged with a valid proof when
DPoP becomes mandatory. The owner can revoke tokens under either policy.

See [RFC 9449](https://www.rfc-editor.org/rfc/rfc9449.html) for the protocol
and [storage requirements](STORAGE.md#device-and-proof-storage) for custom stores.

## Issuer, metadata and token management

The three options below are independent. Set a fixed public HTTPS issuer to
publish metadata and identify authorization responses. Enable revocation and
introspection explicitly. The host supplies `clients` and `authenticateClient`
as described in the [API](#api).

```ts
import { createAuthorizationServer } from 'oauth20-provider';
import { createSqliteStore } from 'oauth20-provider/sqlite';

const core = createAuthorizationServer({
  issuer: 'https://auth.example',
  resource: 'https://api.example',
  store: createSqliteStore({ filename: './oauth.sqlite' }),
  clients, authenticateClient,
  authorization: {}, refresh: {},
  revocation: true,
  introspection: { clientIds: ['orders-api'] },
});
```

| HTTP route for the example above | Core operation | Caller |
| --- | --- | --- |
| GET `/.well-known/oauth-authorization-server` | `core.metadata()` | Public |
| POST `/revoke` | `await core.revoke(request)` | Client that received the token |
| POST `/introspect` | `await core.introspect(request)` | Allowlisted confidential resource client |

`core.metadata()` returns an immutable HTTP response without opening storage.
Its body describes enabled grants, endpoints, authentication methods and PKCE.
With issuer `https://auth.example/org/`, the discovery path is
`/.well-known/oauth-authorization-server/org` and the default token path is
`/org/token`. Use `endpointPaths` to configure literal absolute paths on the
issuer origin for `token`, `authorization`, `deviceAuthorization`, `revocation` and `introspection`.
For example, `endpointPaths: { token: '/api/token' }` publishes
`https://auth.example/api/token`. Paths use letters, digits, dot, underscore,
tilde, hyphen and slash. See [RFC 8414](https://www.rfc-editor.org/rfc/rfc8414.html#section-3).

The exact issuer string, including a trailing slash, appears as `iss` on
successful and error redirects to validated callback URIs. Clients must compare
it to the expected issuer and check `state` before exchanging the code.
Configuring or changing the issuer separates stored transactions, codes,
consents and tokens into a different namespace. Existing clients will need
fresh credentials. [RFC 9207](https://www.rfc-editor.org/rfc/rfc9207.html#section-2)

Both POST methods use the raw UTF-8 form and headers of a `TokenRequest`.
Send `token` and optionally `token_type_hint=access_token` or
`token_type_hint=refresh_token`. A wrong or unknown hint still searches the
supported token types. Use HTTPS for public routes. Keep issuer and tenant
configuration under host control.

- Revocation checks client ownership, issuer and tenant and revokes the whole
  grant, including linked access and refresh tokens. After removing an API,
  the owner can still revoke a refresh token if the server retains at least
  one of its approved targets. Public clients registered with `none` send
  `client_id`. Confidential clients authenticate with a registered secret
  method. A successful request, unknown token or already inactive token returns
  HTTP 200. Tokens belonging to another client are ignored without disclosing
  their status. [RFC 7009](https://www.rfc-editor.org/rfc/rfc7009.html)
- Introspection authenticates an explicitly allowlisted confidential client
  through the configured client repository and secret verifier. Use a dedicated
  registration with no issuance grants for an API that only needs inspection.
  The allowlist applies within each trusted tenant. Invalid credentials or an
  unlisted caller return HTTP 401. Both the server and the caller must allow
  the access token's audience or **every** audience of a refresh token.
  Insufficient audience access returns only `{"active":false}`.
  Inactive, expired, revoked, consumed or
  out-of-bound tokens return only `{"active":false}`. Active responses contain
  `client_id`, `aud`, `iat` and `exp` in epoch seconds, plus available `scope`,
  `sub`, `iss` and `token_type`. Resource services must require `active: true`,
  the correct token type, their audience, the expected issuer and the required
  scopes. DPoP access tokens report `cnf.jkt` and require verification of the
  request proof. Refresh tokens report `token_type: "refresh_token"`.
  [RFC 7662](https://www.rfc-editor.org/rfc/rfc7662.html)

The local demos allow the demonstration client to inspect tokens. Set
`DEMO_ISSUER=https://auth.example` before starting one to also try discovery.
The example URL represents the external HTTPS origin. The local listener uses
loopback HTTP. After obtaining an access token, run the following commands.

```sh
curl http://127.0.0.1:3000/.well-known/oauth-authorization-server
curl --user "$DEMO_CLIENT_ID:$DEMO_CLIENT_SECRET" --data-urlencode "token=$ACCESS_TOKEN" http://127.0.0.1:3000/introspect
curl --user "$DEMO_CLIENT_ID:$DEMO_CLIENT_SECRET" --data-urlencode "token=$ACCESS_TOKEN" http://127.0.0.1:3000/revoke
```

Repeat introspection to verify the inactive response. See the [framework
guide](FRAMEWORKS.md) for routing and the [storage guide](STORAGE.md#management-operations)
for adapter capabilities.

## Persistent SQLite storage

The demo uses memory by default. To persist OAuth records across restarts:

```sh
OAUTH_SQLITE_PATH=./oauth.sqlite DEMO_CLIENT_ID=demo \
  DEMO_CLIENT_SECRET=local-demo-secret DEMO_USER_PASSWORD=local-user-password \
  npm run start:node
# The same database works with npm run start:bun.
```

Applications can import `createSqliteStore` from `oauth20-provider/sqlite` and
inject it as `store`. Options are `filename`, optional `busyTimeoutMs` (default
5000) and an optional clock for tests. The adapter also implements `ConsentStore`,
so it can be explicitly passed as `authorization.consentStore` when remembered
consent is desired. Client registration and browser sessions remain host-owned;
the demo's browser login sessions are not persisted.

The adapter uses native `node:sqlite` / `bun:sqlite`, WAL, `synchronous=FULL` and
`BEGIN IMMEDIATE` transactions. Code exchange atomically commits consumption,
access and initial refresh records; rotation commits consumption, the successor
refresh and its access token. Replay revocation is committed too. Expiry is
checked against a fresh clock after acquiring the write lock.

Use a dedicated database on a local filesystem. New files are created with mode
`0600`; existing permissions are preserved. Keep the database and its WAL files
in a private directory and include them in the deployment's backup strategy.
The schema is versioned; unknown versions are rejected. Native SQLite operations
are synchronous and block the current thread, so this embedded adapter is not
intended for a high-throughput distributed database deployment.

`store.revokeGrant({ grantId, clientId, tenantId?, issuer? })` is a trusted
management API for one family. The client-facing route accepts a token and
derives the grant key after authentication. `await store.pruneExpired()` performs explicit maintenance, retaining
used-code/refresh markers while a family or linked access token may still live.
Schedule maintenance in the host application; the library creates no background job.

## PostgreSQL and Redis

Pass an application-owned pool to `createPostgresStore({ pool })` or a connected
client to `createRedisStore({ client })`. Both support remembered consent and
atomic code exchange, refresh rotation and grant revocation across instances.
The [storage guide](STORAGE.md#postgresql) covers driver setup, lifecycle,
retention, Redis persistence requirements and integration tests.

## API

The ESM package exposes eleven entry points with TypeScript declarations.

```ts
import { createAuthorizationServer, OAuthError } from 'oauth20-provider';
import { createExpressMiddleware } from 'oauth20-provider/express';
import { createHapiAdapter } from 'oauth20-provider/hapi';
import { createFastifyAdapter } from 'oauth20-provider/fastify';
import { createFetchAdapter } from 'oauth20-provider/fetch';
import { createMemoryStore } from 'oauth20-provider/memory';
import { createSqliteStore } from 'oauth20-provider/sqlite';
import { createPostgresStore } from 'oauth20-provider/postgres';
import { createRedisStore } from 'oauth20-provider/redis';
import type { RefreshTokenStore, RotateRefreshTokenInput } from 'oauth20-provider/storage';
import { testStorageAdapter } from 'oauth20-provider/testing';
```

HTTP integrations live in `adapters/http/`. The [Fetch adapter](FRAMEWORKS.md#fetch)
uses native `Request` and `Response` objects. Express, Hapi and Fastify are
optional peer dependencies. Express TypeScript applications also need
`@types/express`. See [FRAMEWORKS.md](FRAMEWORKS.md) for native route and Bearer
integration, consent hooks, body handling and runnable examples.

`createAuthorizationServer` captures grant settings at construction.
Create a new server to change them. Requests use the supplied policy,
client repository and store to evaluate current permissions and credentials.

The factory accepts the following options.

- `clients.findClient(id, context, operation)`: async lookup returning a normalized `Client`.
- `authenticateClient(client, secret, context, operation)`: async verification against the
  application's stored secret hash. The library does not store client secrets.
- `store`: an `AccessTokenStore` with async save/lookup and optional init/close.
- `resource` sets the default audience. See [resource indicators](#resource-indicators)
  to permit more targets.
- Optional `issuer`, `endpointPaths`, `revocation` and `introspection` configure
  [discovery and management endpoints](#issuer-metadata-and-token-management).
- Optional `clock` (epoch milliseconds), `accessTokenTtl` and
  `maxAccessTokenTtl` (positive integer seconds, both default to 3600). A lower
  maximum caps the implicit lifetime. Explicit lifetimes must fit the maximum.
- Optional `policy.authorizeClientCredentials` to deny or narrow scopes, and
  `policy.accessTokenLifetime` to select a bounded server-controlled lifetime.
- Optional `logger.event`, receiving sanitized issuance, denial, failure and replay events.
- Optional `operationTimeoutMs` and `shutdownTimeoutMs` (default 10,000 milliseconds).
- Optional `authorization: { transactionTtl, codeTtl, consentStore, consentTtl }`
  enables code/PKCE and requires an `AuthorizationCodeStore`. Default consent
  transaction TTL is 300 seconds; code TTL is 60 seconds (both maximum 600).
- Optional `refresh: { tokenTtl, familyTtl }` enables rotation and requires
  Authorization Code or Device Flow plus a `RefreshTokenStore`.

A `Client` declares its ID, public/confidential type, allowed `grantTypes`,
`scopes`, optional `defaultScopes`, and allowed `authenticationMethods`.
Client Credentials requires a confidential client. `client_secret_basic` and
`client_secret_post` are supported only when registered for that client;
Basic is used in the example. Missing scope uses `defaultScopes` or an empty set.
No refresh token or user identity is issued for this flow.

The core exposes `token(request)`, `authenticate(request)`, `resourceError(error)`,
`ready()` and `close()`. Token input is a raw form body and headers; results are
HTTP DTOs independent of Express. `authenticate` returns an immutable per-request
`AuthContext` or throws. The Express adapter stores that context in
`res.locals.oauth`, and `bearer({ scopes, resource })` enforces resource access.

For Authorization Code, register `Client.redirectUris`. Public clients use
`authenticationMethods: ['none']`; confidential clients still authenticate at
the token endpoint. Both require S256, with a 43–128 character unreserved
verifier. Redirects use exact string matching: HTTPS, or HTTP on the literal
loopback addresses `127.0.0.1` / `[::1]`. Wildcards, fragments, userinfo, custom
schemes and dynamic port matching are not supported by this profile.

`authorize({ query, identity, context })` accepts raw query text and a trusted
`identity: { subjectId, sessionId }`. It returns either an HTTP response or
`{ kind: 'consent', transactionId, csrfToken, clientId, scopes, resource, resources?, expiresAt }`.
The host renders consent and calls `decide({ body, identity, context })` with a
raw form containing **only** `transaction_id`, `csrf_token` and
`decision=approve|deny`. Client, redirect, state, resource, scopes and PKCE are
loaded from the server transaction. Subject, session, tenant, expiry and CSRF
must match; approval and denial both consume the transaction once.

Express provides `oauth.authorization({ getIdentity, renderConsent })` and
`oauth.decision({ getIdentity })`. The host supplies authenticated identity;
an absent identity returns 401, leaving login routing to the application.
See [the demonstration integration](examples/express/authorization.ts).

`policy.authorizeAuthorizationCode` may deny or narrow scopes before consent
and again before token issuance. An optional `ConsentStore` records consent
for a subject/client/tenant/resource, scopes, expiry and revocation status.
Only an active consent covering the requested scopes can skip the form.
When one SQLite, PostgreSQL or Redis store handles codes and consent, it checks
the consent revision atomically with code creation. With independent stores the
core rechecks consent before disclosing the code. See [storage guarantees](STORAGE.md#remembered-consent).
Expanded permissions require new approval. Consent persistence errors fail
closed. A save failure after atomic code creation exposes no code; the orphan
expires. Without a ConsentStore, each request displays consent.

Mount the token middleware **before** `express.urlencoded()` or `express.json()`:
raw input is necessary to detect duplicate parameters. Bodies are limited to
16 KiB. Malformed requests return JSON OAuth errors, with no internal error
messages or stack traces.

Client and token records can carry a `tenantId`. Supply it through the core's
trusted `RequestContext`, or the Express adapter's `getContext(request)` option.
Client lookup, issuance and Bearer checks enforce the same tenant. The library
never obtains tenant identity from Host or other request headers automatically.

## Trusted context, cancellation and events

`RequestContext.attributes` carries application-validated metadata such as device
ID, authentication method or risk information:

```ts
const context = {
  requestId: 'request-123',
  tenantId: 'tenant-1',
  attributes: { deviceId: 'device-42', authentication: { method: 'mfa' }, riskScore: 10 },
};
```

Each operation takes a deeply frozen copy of these plain JSON attributes. Later
caller mutations cannot change its decisions. Cycles, accessors, functions,
class instances and non-finite numbers are rejected. Limits are 256 values,
8 nesting levels and 16 KiB of keys/string data. Metadata reaches client/auth
and policy callbacks, but is never automatically stored in token records or logs.
Validate it in the host instead of copying arbitrary request headers.

Core request objects accept `signal` and `timeoutMs`. The per-request timeout
can shorten the server's `operationTimeoutMs`, not extend it. Client lookup and
authentication receive `OperationContext` as their final argument; policy hooks
receive `input.operation`. It contains `signal`, real `deadlineAt` and
`throwIfAborted()`. This budget is independent of the injected token TTL clock.
Use its signal for network I/O and check it before side effects.

Reads and policy waits can time out promptly; a late result cannot resume token
issuance. Persistence is a commit barrier: the core awaits the final outcome.
All included stores check cancellation before mutations. SQLite and PostgreSQL
also check after locking and before COMMIT. Redis checks the deadline inside
its script. Custom adapters
receive the same context as their last argument and must enforce it transactionally.
Persistence methods must settle only after commit or rollback; detached writes
violate this contract. Do not implement cancellation as a race around a database write.

If an adapter ignores cancellation during a write, the core waits for its known
outcome, even beyond the budget. A successful committed write remains a successful
response. Synchronous native work cannot be preempted by a JavaScript timer;
SQLite checkpoints detect elapsed deadlines when control returns.

`ready({ signal, timeoutMs })` is bounded for its caller. Concurrent callers share
initialization. After an initialization failure the next operation retries it.
A caller timeout alone leaves an in-progress attempt shared.
`close({ timeoutMs })` stops new operations and drains accepted work. A shutdown
deadline rejects with `ShutdownTimeoutError`; it does not claim resources are
closed or close the store underneath an unresolved write. Cleanup continues after
safe settlement; another `close()` call can await the same drain. The core also
exports `OperationTimeoutError` and `OperationCancelledError`. HTTP methods return
safe `server_error` responses without exposing arbitrary abort reasons.

HTTP adapters bound `getContext`/`getIdentity` with their own `operationTimeoutMs`
(default 10 seconds), pass context to host callbacks, and forward the signal
and remaining budget to the core. Hapi and Express start this budget after body
parsing. Fastify starts it in the OAuth plugin's `onRequest` hook. Fetch includes
streaming the form body and observes `request.signal`. The HTTP
server's body/read timeouts remain host-owned. A transport disconnect cancels work when the
runtime emits the corresponding public HTTP event. Bun 1.3.10 can omit that event
after a completed request body; the adapter deadline remains the fallback.
Direct core `AbortSignal` cancellation works independently of transport events.
Consent rendering is awaited and receives the operation context as its last
argument for cooperative cancellation.

Events include `token_issued`, `authorization_denied`, `token_rejected`,
`refresh_reuse_detected`, `authorization_code_reuse_detected`, `grant_revoked`,
`storage_failed`, operation timeout/cancellation and shutdown timeout. Payloads
contain permitted identifiers, static reasons, timestamps and durations only.
Attributes, credentials, Error/cause and arbitrary abort reasons are excluded.
Core revocation events cover observed replay and completed client revocations
(`reason: "client_revocation"`). Direct store management and host
hooks running before core entry need host instrumentation. Events are best effort
and never join commit/shutdown.
`logger.onError(failure)` reports rejected or timed-out delivery with a sanitized
reason. `logger.timeoutMs` defaults to 1,000 ms; errors in `onError` do not recurse.

The memory store is isolated per instance, stores SHA-256 token hashes, and
copies records at its boundary. It is for examples and tests; records disappear
on shutdown and it provides no cross-process durability. Each server owns its
store lifecycle: share data through a real adapter, not one memory-store instance
with multiple independently closing providers. Deploy token endpoints over HTTPS.

For code/PKCE, the same store must implement `AuthorizationCodeStore`:
transaction save/lookup, atomic consume+code creation, code lookup retaining
consumed bindings, and atomic code consume+access-token persistence with replay
revocation. The immutable version identifies the bindings, not consumption state.
Expiry must be checked at commit, including after asynchronous policy work.
Durable adapters must enforce these guarantees in the database across processes;
a process-local mutex or separate get/delete/save calls are insufficient.
The memory adapter implements the contract in one process and retains used-code
markers until close; it is not a production retention/cleanup strategy.
Refresh-enabled servers require `RefreshTokenStore`, extending the same atomic
code exchange with initial refresh persistence and atomic rotation/revocation.

The package includes Memory and SQLite for local use, plus PostgreSQL and
Redis for shared storage.
Custom adapters implement the public contracts from `oauth20-provider/storage`.
The [custom storage example](examples/custom-storage/run.ts) uses the public
`testStorageAdapter` checks and a Client Credentials exchange. After building,
run `node examples/custom-storage/run.ts` or `bun examples/custom-storage/run.ts`.
See [STORAGE.md](STORAGE.md) for method signatures, lifecycle hooks, atomic
mutations, cancellation checkpoints and adapter verification.

See [the working example](examples/express/app.ts),
[public contracts](src/core/types.ts), and [regression tests](tests/core.test.ts).

## Code organization

`src/` contains the toolkit core, protocol parsing and public contracts. Framework
and storage implementations live in `adapters/`; `examples/` demonstrates the host
application's integration. The server factory assembles dependencies and named
request handlers. Each handler receives explicit parameters; its validation
functions describe the binding or protocol rule they enforce.

| Location | Responsibility |
| --- | --- |
| `src/core/server.ts` | Assemble the public server API. |
| `src/core/contracts/` | Public configuration, hooks, requests and result interfaces. |
| `src/core/constants.ts` | Core defaults and limits, with duration units in their names. |
| `src/core/runtime/` | Resolve server settings, clock, request execution and shutdown. |
| `src/core/token/` | Token endpoint, client authentication and Bearer checks. |
| `src/core/device/` | Device authorization, user confirmation, polling and issuance. |
| `src/core/resources.ts` | Server and client resource selection and audience checks. |
| `src/core/dpop/` | ES256 verification, proof claims, thumbprints and replay checks. |
| `src/core/management/` | Issuer and public paths, metadata, token status and revocation. |
| `src/core/authorization/`, `src/core/refresh/` | Flow contracts, configuration, checks and named handlers. |
| `src/core/operation/`, `src/core/dependencies/`, `src/core/telemetry/` | Cancellation, scoped dependency bindings and event delivery. |
| `src/protocol/` | Framework-independent protocol parsing and responses. |
| `adapters/http/express/`, `adapters/http/hapi/`, `adapters/http/fastify/` | Native framework integrations and their tests. |
| `adapters/http/fetch/` | Fetch routing, streamed forms, consent and resource authentication. |
| `adapters/http/shared/` | HTTP headers, raw form decoding, response helpers, deadlines and disconnect handling. |
| `src/storage/` | Public storage entry point, records, interfaces and named mutation inputs. |
| `adapters/storage/memory/store.ts`, `adapters/storage/memory/` | Memory factory and separate operation modules. |
| `adapters/storage/sqlite/store.ts`, `adapters/storage/sqlite/` | SQLite factory, operation modules, driver, schema and queries. |
| `adapters/storage/shared/validation.ts` | Shared storage record and binding checks. |
| `adapters/storage/postgres/`, `adapters/storage/redis/` | Driver interfaces, PostgreSQL schema and transactions, Redis scripts. |
| `adapters/storage/shared/atomic/` | Credential transitions shared by PostgreSQL and Redis. |
| `adapters/storage/*/*.test.ts` | Storage tests beside the implementations. |
| `tests/` | Core and HTTP integration tests, with shared process and package fixtures. |
| `testing/storage/` | Reusable contract checks for storage adapter authors. |
| `examples/` | Runnable host application integration through the public package API. |

Configure each server through `AuthorizationServerOptions`. The runtime resolves
defaults in `src/core/runtime/configuration.ts`; flow-specific settings have
their own `configuration.ts` modules. Protocol constants, SQL, schema and adapter
settings live beside the modules that own them. A custom store supplies its own
factory and options while implementing the common storage interface.

## Validation

```sh
npm run typecheck
npm run build
npm run test:node
npm run test:bun
npm run test:package
# Or all of the above:
npm run check
```

Run the browser regression separately. The first command installs the
matching headless Chromium binary. The second builds the example and runs
the test against two loopback origins.

```sh
npx playwright install --only-shell chromium
npm run test:browser
```

Chromium submits the real login and consent forms and reaches the client
callback on approval, denial and an invalid scope. The approval case also
redeems the code with PKCE. CI runs this check on Node.js 26.

To prepare and verify an archive:

```sh
npm audit --audit-level=low
mkdir -p release
npm pack --json --pack-destination release > release/pack.json
npm run check:package -- release/pack.json
npm run test:package -- release/oauth20-provider-1.0.0-rc.1.tgz
```

`npm pack` runs the build through `prepack`; `pack.json` contains npm's file
inventory and integrity value. The final command tests that exact archive.
See the [repository release guide](https://github.com/t1msh/node-oauth20-provider/blob/master/RELEASE.md)
for the remote workflow and publication process.

The same protocol, HTTP and isolation scenarios run in actual Node.js and Bun
processes. SQLite tests use independent connections and real Node/Bun child
processes against one file, and force an actual COMMIT failure to verify rollback.
When running a single runtime suite, the cross-runtime SQLite race skips
only if the other executable is missing. A failed runtime probe fails the test.
Package checks install a tarball, compile a separate typed consumer fixture
against its declarations and check all eleven public imports. They first load
core, Fetch and storage adapters without framework peers or database drivers, then exercise Hapi/Fastify native
lifecycles, reuse persisted credentials across Node/Bun and run SQLite-backed
source/compiled examples. The Express example additionally covers login, code
exchange, refresh and replay.
HTTP checks need loopback ports. Set the [test database URLs](STORAGE.md#integration-tests)
to include PostgreSQL and Redis contracts locally. CI runs both with service containers.
CI covers Node 24.12 / 26 and Bun 1.3.10 / latest stable.

The core has no runtime dependency. Express, `@hapi/hapi` and Fastify are
optional peer dependencies needed by their respective adapters. Dependencies are
pinned in `package-lock.json`. The candidate package exports compiled ESM
and `.d.ts` files.

## Supported grants

The server accepts `client_credentials` and, when explicitly enabled,
`authorization_code`, `urn:ietf:params:oauth:grant-type:device_code` and
`refresh_token`. Other grants return
`unsupported_grant_type`.

MIT. See [LICENSE](LICENSE).
