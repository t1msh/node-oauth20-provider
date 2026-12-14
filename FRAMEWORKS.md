# Framework adapters

The OAuth core accepts plain request objects and returns HTTP response objects.
Fetch, Express, Hapi and Fastify integrations live in `adapters/http/`.
Express, Hapi and Fastify are optional peers. Fetch uses the native web APIs
available in Node.js and Bun.

| Import | Factory | Successful Bearer context |
| --- | --- | --- |
| `oauth20-provider/express` | `createExpressMiddleware(core, options?)` | `response.locals.oauth` |
| `oauth20-provider/hapi` | `createHapiAdapter(core, options?)` | `request.app.oauth` |
| `oauth20-provider/fastify` | `createFastifyAdapter(core, options?)` | `request.oauth` |
| `oauth20-provider/fetch` | `createFetchAdapter(core, options?)` | Return value of `await oauth.authenticate(request, options?)` |

Each adapter supports token issuance, metadata, revocation, introspection,
resource authentication, authorization consent and decisions. The core applies the same client registration, PKCE,
scope, resource, tenant, expiry and refresh-rotation rules. Bearer context is an
immutable snapshot belonging to one request.

Only GET starts an authorization transaction. HEAD requests cannot trigger
login, consent or code issuance in the adapters. Token and decision routes
accept UTF-8 URL-encoded POST bodies up to 16 KiB. Mount them before any host
parser that would replace the original bytes with a parsed object.

Configure [issuer and management](README.md#issuer-metadata-and-token-management)
on the core. `core.endpoints` contains the public paths of enabled endpoints.
Register the listed routes at those paths, accounting for any proxy rewrites.
Metadata is public and independent of request headers. Revocation and
introspection use the same raw form parsing, trusted context and operation
budget as token issuance. A disabled operation returns HTTP 404 in the core.

Call `await core.ready()` before accepting traffic. The host owns HTTP and core
shutdown; adapters do not close a core that other routes may still use.

## Device Flow and DPoP

When `device` is configured, Fetch and Fastify route POST requests to
`core.endpoints.deviceAuthorization`. In Express register
`app.post(core.endpoints.deviceAuthorization!, oauth.deviceAuthorization)`
before other body parsers. In Hapi use `app.route(oauth.deviceAuthorization())`.
The session, review page and decision form belong to the host application.
See [Device Flow](README.md#device-flow) for the review and confirmation calls.

For DPoP, supply the public HTTPS origin of the API in the resource guard.
Express, Hapi and Fastify accept
`oauth.bearer({ publicOrigin: 'https://api.example', resource: 'urn:orders' })`.
Fetch accepts the same options in `oauth.authenticate(request, options)`.
The guard combines the configured origin with the actual request path. It
ignores Host and forwarding headers. Keep the public path unchanged at the
proxy or pass the trusted external URL directly to `core.authenticate`.
The token endpoint URL comes from the issuer origin and configured token path.

## Fetch

```ts
import { createFetchAdapter } from 'oauth20-provider/fetch';

const oauth = createFetchAdapter(core);
async function handle(request: Request): Promise<Response> {
  if (new URL(request.url).pathname !== '/resource') return oauth.fetch(request);
  const auth = await oauth.authenticate(request, { scopes: ['read'] });
  if (auth instanceof Response) return auth;
  return Response.json({ clientId: auth.clientId });
}
```

Use `handle` in a Fetch-compatible host, for example `Bun.serve({ fetch: handle })`.
On Node.js the host supplies a web `Request`. The [standalone example](examples/fetch/run.ts)
exercises both routes in process. Run `node examples/fetch/run.ts` or
`bun examples/fetch/run.ts` after the build.

`oauth.fetch` matches `core.endpoints` by pathname. Unknown paths return 404
and unsupported methods return 405 with `Allow`. To serve browser authorization,
enable it on the core and supply `authorization: { getIdentity, renderConsent,
decisionPath: '/decision' }` to the adapter. The decision path is optional
and defaults to `/decision`. Return a web `Response` from
`renderConsent(challenge, request, operation)`. The adapter adds no-store,
referrer and content security headers. The host owns session authentication.

Pass the original, unread request. POST handlers count bytes while reading the
stream and reject malformed UTF-8 or oversized input before host hooks. Fetch
exposes normalized headers. Reject duplicate Authorization and Content-Type
fields at the HTTP boundary if the host discards them during normalization.
The adapter observes `request.signal` and starts its deadline before reading
the body. Host callbacks can read request headers and cookies after parsing.

## Express

```ts
import express from 'express';
import { createExpressMiddleware } from 'oauth20-provider/express';

const app = express();
const oauth = createExpressMiddleware(core);
app.post(core.endpoints.token, oauth.token);
if (core.endpoints.metadata) app.get(core.endpoints.metadata, oauth.metadata);
if (core.endpoints.revocation) app.post(core.endpoints.revocation, oauth.revoke);
if (core.endpoints.introspection) app.post(core.endpoints.introspection, oauth.introspect);
app.get('/resource', oauth.bearer({ scopes: ['read'] }), function resource(_request, response) {
  response.json({ clientId: response.locals.oauth.clientId });
});
```

Mount all OAuth POST handlers before `express.urlencoded()` or
`express.json()` so duplicate form parameters remain detectable. TypeScript
applications also install `@types/express`.

Authorization routes use `oauth.authorization({ getIdentity, renderConsent })`
and `oauth.decision({ getIdentity })`. The host renderer writes its response.
The [Express example](examples/express/authorization.ts) includes browser login,
session binding and a consent form.

## Hapi

Hapi's published TypeScript declarations import Joi types. TypeScript applications
also install `joi` (version 17.13.8 or 18.3.1 and compatible releases); the OAuth
adapter does not use it for runtime validation.

```ts
import Hapi from '@hapi/hapi';
import { createHapiAdapter } from 'oauth20-provider/hapi';
import type { HapiOAuthAppState } from 'oauth20-provider/hapi';

const app = Hapi.server();
const oauth = createHapiAdapter(core);
app.route(oauth.token());
if (core.endpoints.metadata) app.route(oauth.metadata());
if (core.endpoints.revocation) app.route(oauth.revoke());
if (core.endpoints.introspection) app.route(oauth.introspect());
app.route({
  method: 'GET', path: '/resource',
  options: { pre: [oauth.bearer({ scopes: ['read'] })] },
  handler(request) {
    return { clientId: (request.app as HapiOAuthAppState).oauth?.clientId };
  },
});
```

`token()` uses the core token path. The metadata, introspection and revocation
builders require their respective features to be enabled. `authorization({ getIdentity,
renderConsent, path? })` builds a GET route at `/authorize`;
`decision({ getIdentity, path? })` builds a POST route at `/decision`.
Register the returned route objects to retain their raw payload settings and
safe parsing-error responses. Hapi supplies its normal method-routing behavior.

The Hapi renderer returns a native response object, string or JSON body. Its
arguments are `(challenge, request, h, operation?)`. Use the exported
`HapiOAuthRequest` or `HapiOAuthAppState` for typed request state.

Hapi routes use `payload.parse: false` and `output: 'data'` to preserve the raw
form body, with a 16 KiB limit and an OAuth error `failAction`. See the
[Hapi payload API](https://hapi.dev/api/21.x.x/#route.options.payload).

## Fastify

```ts
import Fastify from 'fastify';
import { createFastifyAdapter } from 'oauth20-provider/fastify';

const app = Fastify();
const oauth = createFastifyAdapter(core);
await app.register(oauth.plugin);
app.get('/resource', { preHandler: oauth.bearer({ scopes: ['read'] }) }, function resource(request) {
  return { clientId: request.oauth?.clientId };
});
```

The plugin registers the token route and all enabled metadata, revocation and
introspection routes. With discovery, configure public paths in the core's
`endpointPaths` and register the plugin at the root so that the well-known
path and advertised URLs match. Without discovery, `tokenPath`, `authorizationPath`
and the Fastify registration prefix remain available. `decisionPath` sets the
host form target.

Supply `authorization: { getIdentity, renderConsent }` to register GET
`/authorize` and POST `/decision`. The renderer writes to `reply` and receives
`(challenge, request, reply, operation?)`. The package declares the optional
readonly `request.oauth` property for TypeScript.

Register `oauth.plugin` through Fastify's normal `register()` boundary. Its raw
body parser and 16 KiB limit are scoped to the OAuth routes, preserving the host
application's parsers. This follows Fastify's
[parser encapsulation](https://fastify.dev/docs/latest/Reference/ContentTypeParser/).

## Host hooks and deadlines

Each factory accepts `getContext(request, operation?)` and
`operationTimeoutMs` (default 10 seconds). Supply trusted tenant and application
attributes from authenticated host state. `getIdentity` returns an authenticated
`{ subjectId, sessionId }` or `null`; OAuth query/body values cannot establish
that identity. Host consent pages submit `transaction_id`, `csrf_token` and
`decision=approve|deny` to the decision route.

### Consent page policy

The adapters set `Cache-Control: no-store`, `Pragma: no-cache` and
`Referrer-Policy: no-referrer`. They preserve a host-supplied
`Content-Security-Policy` header. Set it in middleware before the Express
handler, in a Fastify hook, or on the response returned by the Fetch or
Hapi consent renderer. Without a host policy the default is
`default-src 'none'; frame-ancestors 'none'; base-uri 'none'`.

A custom policy replaces the entire default. Include your own framing
and base URL restrictions. Chromium can apply [form-action](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Content-Security-Policy/form-action)
to redirects after a form POST. A policy of `form-action 'self'` can block
the registered callback on another origin. The default omits that directive.
Keep form targets fixed, escape rendered values and test login and consent
redirects with your actual policy.

### Deadlines

The deadline covers host hooks and the remaining core operation. Hapi and
Express begin after body buffering; Fastify starts in the OAuth plugin's
`onRequest` hook. Configure framework body/read timeouts in the host server.
Disconnect events cancel cooperative work; the deadline covers runtimes that
omit a disconnect notification. See [README.md](README.md#trusted-context-cancellation-and-events)
for the Node.js/Bun cancellation behavior.

Core writes and consent rendering await their actual outcome. An adapter does
not send an early timeout while an unknown commit or response write continues.
The operation context is available to hooks for cooperative cancellation.
Use the adapter deadline for handler work; an independently configured framework
handler/response timeout can send its own response before a pending write settles.

## Runnable examples

After `npm ci --ignore-scripts` and `npm run build`, choose a framework:

```sh
DEMO_CLIENT_ID=demo DEMO_CLIENT_SECRET=local-demo-secret node examples/hapi/server.ts
DEMO_CLIENT_ID=demo DEMO_CLIENT_SECRET=local-demo-secret bun examples/fastify/server.ts
```

Both examples run with either Node.js or Bun. Their compiled entry points are
`dist/examples/hapi/server.js` and `dist/examples/fastify/server.js`. They serve
Client Credentials at `/token` and a Bearer-protected `/resource`, using memory
by default or SQLite when `OAUTH_SQLITE_PATH` is set. `PORT` defaults to 3000;
the listener binds to `127.0.0.1`. Each example handles SIGINT/SIGTERM shutdown.

The [Hapi example](examples/hapi/app.ts) and
[Fastify example](examples/fastify/app.ts) use the public package imports.
Adapter tests beside their implementations cover consent and PKCE as well as
raw input, resource access, trusted context and operation deadlines.

With Bun 1.3.10 and Hapi 21.4.12, Hapi's `server.inject()` can return an empty
serialized payload even for a plain Hapi route. Hapi wire responses are verified
through real HTTP on both runtimes; use a listening server when testing response
bodies under that combination.

Hapi can terminate an oversized chunked request at the native reception layer
before an OAuth JSON response can be delivered. Normal requests with a declared
body length return the adapter's 413 error when they exceed 16 KiB.
