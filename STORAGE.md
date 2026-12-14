# Storage adapters

Import the extension contracts from `oauth20-provider/storage`. Their complete
signatures, record fields and mutation parameters live in
[`src/storage/contracts.ts`](src/storage/contracts.ts). The core receives an
adapter through `createAuthorizationServer({ store, ... })`; remembered consent
uses the separate `authorization.consentStore` option.

| Contract | Required capabilities |
| --- | --- |
| `AccessTokenStore` | Save and find access tokens; optional `init` and `close` lifecycle methods. |
| `AuthorizationCodeStore` | Access tokens, consent transactions, code creation and atomic code redemption. |
| `RefreshTokenStore` | Authorization codes, atomic refresh rotation and grant revocation. |
| `RevocableTokenStore` | Access tokens plus grant revocation for the public revocation endpoint. |
| `ManagedRefreshTokenStore` | Refresh rotation plus an active-only lookup for introspection and revocation. |
| `ConsentStore` | Find and save remembered consent for one issuer/user/client/tenant/resource combination. |
| `DeviceStore` | Reserve device and user code hashes, read by either hash and update by revision. |
| `DPoPReplayStore` | Atomically claim each proof identifier until its expiry. |

Choose the smallest contract supported by the configured grants. Enabling
authorization codes requires `AuthorizationCodeStore`; enabling refresh tokens
requires `RefreshTokenStore`. TypeScript uses `AuthorizationServerOptions` to
check each combination. The factory checks the same capabilities at runtime
for JavaScript hosts.

| Server options type | Required store | Enabled settings |
| --- | --- | --- |
| `ClientCredentialsServerOptions` | `AccessTokenStore` | Client Credentials only |
| `AuthorizationCodeServerOptions` | `AuthorizationCodeStore` | `authorization: {}` |
| `RefreshTokenServerOptions` | `RefreshTokenStore` | `authorization: {}, refresh: {}` |
| `DeviceRefreshServerOptions` | `RefreshTokenStore` and `DeviceStore` | `device: { verificationUri }, refresh: {}` |

Import these options from `oauth20-provider`. `BaseServerOptions` describes
the shared repository, authentication, resource, timeout and policy settings.

## Included adapters

Memory, SQLite, PostgreSQL and Redis implement the full token contract.
Their implementations and adapter tests live in `adapters/storage/`, separate from the
core and public contracts in `src/`. The `examples/` application shows integration
through the package API.

| Public import | Factory and options | Implementation |
| --- | --- | --- |
| `oauth20-provider/memory` | `createMemoryStore(): ManagedRefreshTokenStore` | [`memory/store.ts`](adapters/storage/memory/store.ts) and [`memory/`](adapters/storage/memory) |
| `oauth20-provider/sqlite` | `createSqliteStore(options: SqliteStoreOptions): SqliteStore` | [`sqlite/store.ts`](adapters/storage/sqlite/store.ts) and [`sqlite/`](adapters/storage/sqlite) |
| `oauth20-provider/postgres` | `createPostgresStore({ pool, initializeSchema? })` | [PostgreSQL](adapters/storage/postgres) |
| `oauth20-provider/redis` | `createRedisStore({ client, prefix? })` | [Redis](adapters/storage/redis) |

Memory storage is isolated to one adapter instance and is intended for tests and
examples. SQLite uses the runtime's native driver on Node.js and Bun. Its options
are `filename`, optional epoch-millisecond `clock`, and optional `busyTimeoutMs`
(default 5,000; range 0–60,000). `SqliteStore` additionally exposes
`pruneExpired(operation?)` for explicit maintenance.

The Memory and SQLite factories assemble named repositories. Each keeps access-token,
authorization-code and refresh operations visible in separate files. SQLite
also separates consent, maintenance, connection lifecycle, driver loading,
schema and parameterized queries. Shared credential checks are documented in
[`shared/validation.ts`](adapters/storage/shared/validation.ts). SQLite keeps its schema,
queries and settings in [`schema.ts`](adapters/storage/sqlite/schema.ts),
[`queries.ts`](adapters/storage/sqlite/queries.ts) and
[`constants.ts`](adapters/storage/sqlite/constants.ts). `src/storage/` contains only the
public [`contracts.ts`](src/storage/contracts.ts) and
[`index.ts`](src/storage/index.ts) entry point.

## PostgreSQL

Install `pg` and, for TypeScript, `@types/pg`. The adapter accepts a pool
implementing `PostgresPool`. The application configures credentials, TLS,
connection limits, timeouts and the pool's error handler.

```ts
import { Pool } from 'pg';
import { createPostgresStore } from 'oauth20-provider/postgres';

const pool = new Pool({ connectionString: process.env.DATABASE_URL, connectionTimeoutMillis: 3000 });
const store = createPostgresStore({ pool });
await store.init();
```

By default the adapter creates the `oauth_credentials` table and retention
index on first use. Configure a trusted schema in the pool's search path.
For a restricted runtime role, execute the exported `POSTGRES_SCHEMA` once
with a migration role, grant the runtime role SELECT, INSERT, UPDATE and DELETE
on the table, and set `initializeSchema: false`. Schedule `await store.pruneExpired()`
in the host to remove records past their retention deadlines.

Each mutation uses [one checked-out connection](https://node-postgres.com/features/transactions)
and [transaction-level advisory locks](https://www.postgresql.org/docs/current/explicit-locking.html#ADVISORY-LOCKS)
in a consistent order, including for keys that have no row yet. After locking,
the adapter verifies the read set and checks expiry again before commit.
Call `await pool.end()` after the core and all other pool users have stopped.

## Redis

Install `@redis/client` and connect it before passing it to the factory.
The `RedisClient` contract requires `sendCommand` with standard string replies.

```ts
import { createClient } from '@redis/client';
import { createRedisStore } from 'oauth20-provider/redis';

const client = createClient({ url: process.env.REDIS_URL!, disableOfflineQueue: true });
client.on('error', function report() { console.error('OAuth Redis connection error'); });
await client.connect();
const store = createRedisStore({ client, prefix: 'orders' });
await store.init();
```

Use one Redis 7+ primary with a dedicated namespace, persistence appropriate
to your recovery requirements and a `noeviction` memory policy. Losing a
revocation or consumption marker can change which credentials are accepted.
Avoid stale replica reads. Redis Cluster is unsupported. Prefixes accept
1–128 ASCII letters, digits, dots, underscores or hyphens and default to `oauth20`.
All instances sharing records must use the same prefix.

The adapter uses [atomic Lua scripts](https://redis.io/docs/latest/develop/programmability/eval-intro/)
with GET, EXISTS, TIME, MSET and PEXPIREAT. Permit EVAL and these commands
on the store's keys. It checks conditions, collisions, [expiry permissions](https://redis.io/docs/latest/develop/programmability/lua-api/#redisacl_check_cmdcommand-arg)
and deadlines before a single MSET. Redis expires keys automatically.
Close the client with `await client.close()` after all users have stopped.

## Shared storage behavior

Use the returned store in `createAuthorizationServer({ ...options, store })`.
To remember consent, also pass that same instance as `authorization.consentStore`.
Calling `await core.close()` closes the adapter. The application owns the injected
pool or Redis client. Keep application and database clocks synchronized.
Configure bounded connection and command timeouts, and avoid automatic retries
of writes with unknown outcomes.

Both adapters use [the same credential transitions](adapters/storage/shared/atomic).
For a valid replay they commit revocation of the entire grant. Consumed codes
and refresh tokens remain available for replay detection while descendants
can be active. A family can issue an access token just before its deadline,
so retention allows an additional maximum access lifetime (365 days).
Revocation markers allow for a code, a refresh family and a final access
lifetime (up to 730 days plus 10 minutes). Plan capacity for this retention.
Ordinary access tokens, pending transactions and consents use their own expiry.

## Integration tests

Use disposable databases. Tests write records, create the PostgreSQL table,
run retention cleanup and use a random Redis namespace. Each suite is enabled
by its own environment variable. CI enables both.

```sh
export OAUTH_TEST_POSTGRES_URL=postgresql://localhost/oauth_test
export OAUTH_TEST_REDIS_URL=redis://127.0.0.1:6379
npm run check
```

The Redis variable also accepts an absolute Unix socket path. The tests cover
the public storage contract, concurrent operations across two connections,
remembered consent, management and an end-to-end Fetch authorization flow.
The installed-package check issues a token in Node.js, introspects and revokes
it in Bun, then confirms inactivity in Node.js for each configured database.

## Device and proof storage

All four factories support these optional capabilities. The extension
[interfaces](src/storage/extensions.ts) are exported from `oauth20-provider/storage`.
Enable only the methods needed for your configured grants. The same adapter
must own both device state and token persistence.

- Reserve both hashes in `saveDevice` and return false on conflict. Raw codes
  stay outside storage. `findDevice` and `findDeviceByUserCode` return detached
  snapshots. `updateDevice` must check the previous revision, immutable bindings,
  expiry and permitted state transition together with the write. A pending
  request can be approved or denied once. Polling updates its interval and
  deadline under the same revision check. Successful exchange consumes an
  approved request and inserts access and optional refresh tokens in one commit.
  Return false for a lost revision race. Throw on uncertain write outcomes.
- `claimDPoPProof(digest, expiresAt, now, operation?)` receives a digest of
  the proof key thumbprint and identifier. Return true only for the first claim
  in the window. All instances validating the same keys must share the replay
  store. Keep the marker until the absolute millisecond deadline.
- Preserve `dpopJkt` in every bound record. Check it before code redemption
  or refresh replay handling. Preserve the entire approved `resources` list
  across code creation and refresh rotation. Access tokens carry one
  `resource` from that list. Copy and freeze both resource and scope arrays.
- SQLite and PostgreSQL remove expired extension records in `pruneExpired()`.
  Redis uses key expiry. Memory is process-local and clears its state on close.

## Implementing an adapter

The [working adapter](examples/custom-storage/store.ts) connects an application
key/value backend to the two operations required for Client Credentials.
It serializes a detached record under its hash and uses a conditional insert.
The [demo backend](examples/custom-storage/backend.ts) stores expiring records
in a local map. Replace it with your own backend using the same `TokenBackend`
interface. The [runnable example](examples/custom-storage/run.ts) verifies the
contract and authenticates a request with the resulting token.

```ts
import { createAuthorizationServer } from 'oauth20-provider';
import type { BaseServerOptions } from 'oauth20-provider';
import { createCustomStore } from './store.ts';
import type { TokenBackend } from './store.ts';

export function createService(options: BaseServerOptions, backend: TokenBackend) {
  return createAuthorizationServer({ ...options, store: createCustomStore(backend) });
}
```

The contract's named input types are `CompleteAuthorizationTransactionInput`,
`RedeemAuthorizationCodeInput` and `RotateRefreshTokenInput`. Redemption returns
`CredentialRedemptionResult`: `issued`, `invalid`, or `reused`. `GrantKey`
identifies a family by issuer, tenant, client and grant. `ConsentKey` identifies one
remembered consent. Keep these bindings separate even when identifiers happen
to match across clients or tenants.

### Records and lifecycle

- Store credential hashes, never raw bearer tokens, authorization codes or
  refresh tokens. Preserve every immutable binding and version in each record.
- Copy input records and scope arrays before persistence, and return detached
  snapshots. Caller mutation must not change saved authority.
- Reject duplicate hashes without overwriting another credential. Failed
  writes must leave the old credential usable for a clean retry.
- Make `init` safe for concurrent callers and `close` idempotent. Closing must
  prevent subsequent reads, writes and reinitialization. Release partially
  acquired resources before rejecting initialization. The next request can
  retry a failed attempt. Concurrent requests share the same attempt.
- Retain consumed code and refresh bindings for replay verification. Do not
  prune them while related credentials can still authorize a request. Access
  lookups must hide revoked grants.

### Management operations

All included stores support `revocation: true` and
`introspection: { clientIds: ['orders-api'] }`. With a custom store the
factory checks the enabled capabilities during setup.

- Keep the optional `issuer` with every transaction, code, consent and token.
  Include it in consent and revocation keys. A record without an issuer belongs
  only to a server configured without an issuer. Include the issuer in direct
  `revokeGrant` calls for issued credentials.
- `revokeGrant(key, operation?)` must durably invalidate all linked tokens for
  this issuer, tenant, client and grant, including any successors committed
  concurrently. Preserve independent grants. Access lookups must hide revoked
  entries. The core waits for the write outcome before reporting success.
- With refresh rotation enabled, either management endpoint additionally
  requires `findActiveRefreshToken(tokenHash, operation?)`. Exclude consumed
  records and revoked grants in one consistent lookup. The core checks the
  returned digest, issuer, tenant, token lifetime and family deadline.
  Return the full original audience list even after an API is removed.
  Introspection requires permission for every target. Owner revocation needs
  at least one target still configured on the server. Keep the stored proof
  binding intact across DPoP policy changes.
  Keep `findRefreshToken` available for replay detection, including consumed
  predecessors. Introspection never consumes a token or triggers replay.
- For an access-only service, introspection uses `findAccessToken` directly.
  Enable revocation by implementing `RevocableTokenStore`.

### Atomic mutations

Use a database transaction, conditional write or equivalent primitive that works
across every server instance sharing the backing store. A process-local mutex is
insufficient for a database shared by multiple processes.

- `completeAuthorizationTransaction` consumes an unconsumed, matching-version,
  live transaction and optionally creates its code in the same commit. A denied
  transaction is consumed without creating a code.
- `redeemAuthorizationCode` consumes the code and persists access plus optional
  refresh credentials together. Verify client, tenant, subject, resource, grant,
  scope and version bindings before treating a consumed credential as replay.
- `rotateRefreshToken` consumes the previous refresh and persists its successor
  and access token together. Preserve original refresh scopes and the absolute
  family deadline; requested access scopes may narrow.
- A valid replay commits revocation of the entire linked grant and returns
  `reused`. Returning `invalid`, a collision, cancellation or storage failure
  must not leave partial consumption or issuance behind.

Check expiry at the write boundary after obtaining the relevant lock. Use a
validated authoritative clock and never allow an older request timestamp to
revive expired credentials. SQLite uses the later of its current clock and the
mutation input's `now`. Consumption must preserve the immutable version so a
later request can verify replay even after the credential's own expiry.

### Remembered consent

Pass the same SQLite, PostgreSQL or Redis instance as `store` and `authorization.consentStore` to
check remembered approval atomically. Each consent write assigns a new
`ConsentRecord.version`, including a revocation or a replacement with identical
scopes. Automatic approval passes
`expectedConsentVersion` to `completeAuthorizationTransaction`. Compare that
revision, the consent key, scopes, expiry and revocation status atomically
with code insertion. A mismatch returns `false` without consuming the
transaction or inserting a code.

For separate repositories or stores without a revision, the core reads consent
again after completion and withholds the code on a mismatch. Independent
databases cannot guarantee atomicity between these operations. An undisclosed
code expires through the normal retention policy. The host owns the lifecycle
of a separately configured consent repository.

### Token response timing

Check access-token expiry after acquiring a write lock, including for Client
Credentials. For a service token the core also checks elapsed time and the
available application clock after saving. Code exchange and refresh rotation
use monotonic elapsed time to assemble the response once the store commits.
An application clock failure cannot discard the committed successor. If a
response is delayed beyond the access lifetime, a committed refresh successor
is returned with `expires_in: 0` so the client can refresh. Without a successor
the endpoint returns `server_error` and withholds the expired access token.

### Cancellation and deadlines

Every operation accepts an optional `OperationContext`, exported with the public
API. Pass its signal to drivers that support cancellation. Call
`operation?.throwIfAborted()` before work, after lock acquisition or other waits,
and immediately before commit. Synchronous driver lock waits can block timer
callbacks, so the explicit deadline check after acquisition is required.

Cancellation observed before commit must roll back the entire mutation. Once a
commit has started, resolve its actual result before returning; a caller must
never receive an early timeout while an unobserved write continues. Shared
initialization must not be cancelled by one caller's shorter deadline.

## Verification

`testStorageAdapter` runs asynchronous assertions in the caller's test runner.
Give it a factory for a fresh, isolated test store. It calls optional `init` and
`close`, including cleanup after assertion failure. Each run creates test
records, performs writes and exercises revocation where available.

```ts
import { testStorageAdapter } from 'oauth20-provider/testing';
import { createSqliteStore } from 'oauth20-provider/sqlite';

await testStorageAdapter({
  createStore() { return createSqliteStore({ filename: ':memory:' }); },
  capabilities: ['accessToken', 'authorizationCode', 'refreshToken'],
});
```

Choose the prefix that matches the store. `['accessToken']` covers lookup,
snapshot isolation, hash collision and cancellation. Add `'authorizationCode'`
for exact expiry, tenant bindings, rollback, concurrent approval, concurrent
exchange and replay. Add `'refreshToken'` for family deadlines, rotation races
and explicit revocation. When the store exposes `findActiveRefreshToken`,
the suite also checks the active, consumed and revoked states. Test records use the current epoch time. A factory
may return a store or a promise. Run separate integration tests for locks and
failures specific to your database driver.

Use the behavior covered by [`memory/store.test.ts`](adapters/storage/memory/store.test.ts),
[`memory/authorization.test.ts`](adapters/storage/memory/authorization.test.ts),
[`sqlite/store.test.ts`](adapters/storage/sqlite/store.test.ts) and
[`operation.test.ts`](tests/operation.test.ts) as a reference for custom adapter
tests. Core and HTTP integration suites and shared process fixtures remain in
`tests/`. Exercise collisions, rollback, exact expiry, immutable snapshots,
tenant/client isolation, replay retention, cancellation before commit and races
between independent connections or processes. Run the adapter under both Node.js
and Bun if it advertises support for both runtimes.
