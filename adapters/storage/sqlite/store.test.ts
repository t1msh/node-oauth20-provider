import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { access, mkdir, mkdtemp, rm, stat, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { setTimeout as delay } from 'node:timers/promises';
import type {
  AccessTokenRecord, AuthorizationCodeRecord, AuthorizationTransaction, RefreshTokenRecord,
} from '../../../src/index.ts';
import { createSqliteStore } from './store.ts';

const time = 3000;
const worker = fileURLToPath(new URL('../../../tests/fixtures/sqlite-worker.ts', import.meta.url));
// Only an absent runtime is optional. Report launch failures and unsuccessful probes in the race test.
const otherRuntime = process.versions.bun ? 'node' : process.env.BUN_BINARY ?? 'bun';
const probe = spawnSync(otherRuntime, ['--version'], { stdio: 'ignore', timeout: 5000 });
const missingRuntime = probe.error && 'code' in probe.error && probe.error.code === 'ENOENT';
const crossRuntimeTest = missingRuntime ? test.skip : test;

function transaction(change: Partial<AuthorizationTransaction> = {}): AuthorizationTransaction {
  return { transactionHash: 'transaction', version: 'transaction-version', csrfHash: 'csrf-hash',
    sessionHash: 'session-hash', subjectId: 'alice', clientId: 'client', tenantId: 'tenant',
    scopes: ['read', 'write'], resource: 'urn:api', redirectUri: 'https://client.example/callback',
    codeChallenge: 'challenge', state: 'state', issuedAt: 1000, expiresAt: 10_000, ...change };
}
function code(change: Partial<AuthorizationCodeRecord> = {}): AuthorizationCodeRecord {
  return { codeHash: 'code', version: 'code-version', grantId: 'grant', clientId: 'client',
    subjectId: 'alice', tenantId: 'tenant', scopes: ['read', 'write'], resource: 'urn:api',
    redirectUri: 'https://client.example/callback', codeChallenge: 'challenge',
    issuedAt: 2000, expiresAt: 10_000, ...change };
}
function accessToken(change: Partial<AccessTokenRecord> = {}): AccessTokenRecord {
  return { tokenHash: 'access', grantId: 'grant', clientId: 'client', subjectId: 'alice',
    tenantId: 'tenant', scopes: ['read', 'write'], resource: 'urn:api',
    issuedAt: time, expiresAt: 50_000, ...change };
}
function refreshToken(change: Partial<RefreshTokenRecord> = {}): RefreshTokenRecord {
  return { tokenHash: 'refresh', version: 'refresh-version', grantId: 'grant', clientId: 'client',
    subjectId: 'alice', tenantId: 'tenant', scopes: ['read', 'write'], resource: 'urn:api',
    issuedAt: time, expiresAt: 30_000, familyExpiresAt: 100_000, ...change };
}
function rotateInput(suffix = 'next') {
  return { tokenHash: 'refresh', version: 'refresh-version', now: 4000,
    accessToken: accessToken({ tokenHash: 'access-' + suffix, issuedAt: 4000, scopes: ['read'] }),
    refreshToken: refreshToken({ tokenHash: 'refresh-' + suffix, version: 'version-' + suffix,
      issuedAt: 4000, expiresAt: 34_000 }) };
}
async function sandbox() {
  const directory = await mkdtemp(join(tmpdir(), 'oauth-sqlite-'));
  const filename = join(directory, 'oauth.sqlite');
  const opened: ReturnType<typeof createSqliteStore>[] = [];
  async function open(clock: () => number = () => time) {
    const store = createSqliteStore({ filename, clock });
    opened.push(store);
    await store.init?.();
    return store;
  }
  return { directory, filename, open, async close() {
    await Promise.all(opened.map(store => store.close?.()));
    await rm(directory, { recursive: true, force: true });
  } };
}
async function saveCode(store: ReturnType<typeof createSqliteStore>, suffix = '') {
  const txn = transaction({ transactionHash: 'transaction' + suffix });
  const saved = code({ codeHash: 'code' + suffix, grantId: 'grant' + suffix });
  await store.saveAuthorizationTransaction(txn);
  assert.equal(await store.completeAuthorizationTransaction({ transactionHash: txn.transactionHash,
    version: txn.version, now: time, code: saved }), true);
  return saved;
}
async function saveFamily(store: ReturnType<typeof createSqliteStore>) {
  await saveCode(store);
  assert.equal(await store.redeemAuthorizationCode({ codeHash: 'code', version: 'code-version',
    now: time, accessToken: accessToken(), refreshToken: refreshToken() }), 'issued');
}

type Work =
  | { operation: 'complete'; input: Parameters<ReturnType<typeof createSqliteStore>['completeAuthorizationTransaction']>[0] }
  | { operation: 'redeem'; input: Parameters<ReturnType<typeof createSqliteStore>['redeemAuthorizationCode']>[0] }
  | { operation: 'rotate'; input: Parameters<ReturnType<typeof createSqliteStore>['rotateRefreshToken']>[0] };

async function race(directory: string, filename: string, work: Work[], crossRuntime = false) {
  const releaseFile = join(directory, 'release-' + crypto.randomUUID());
  const children = [];
  let completionTimer: ReturnType<typeof setTimeout> | undefined;
  try {
    for (const [index, item] of work.entries()) {
      const inputFile = join(directory, 'work-' + index + '-' + crypto.randomUUID() + '.json');
      const readyFile = inputFile + '.ready';
      await writeFile(inputFile, JSON.stringify(item));
      const binary = index === 1 && crossRuntime ? otherRuntime : process.execPath;
      const child = spawn(binary, [worker, filename, readyFile, releaseFile, inputFile], { stdio: ['ignore', 'pipe', 'pipe'] });
      let stdout = ''; let stderr = '';
      child.stdout.on('data', chunk => { stdout += String(chunk); });
      child.stderr.on('data', chunk => { stderr += String(chunk); });
      const result = new Promise<{ result: string | boolean; bun: boolean }>((resolve, reject) => {
        child.once('error', reject);
        child.once('exit', (exitCode, signal) => {
          if (exitCode !== 0) { reject(new Error(`SQLite worker exited ${exitCode}/${signal}: ${stderr}`)); return; }
          try { resolve(JSON.parse(stdout.trim()) as { result: string | boolean; bun: boolean }); }
          catch { reject(new Error('Invalid worker response: ' + stdout + ' ' + stderr)); }
        });
      });
      // Attach immediately so an early failure never creates an unhandled rejection.
      void result.catch(() => {});
      children.push({ child, result, readyFile });
    }
    const deadline = Date.now() + 10_000;
    await Promise.all(children.map(async item => {
      while (true) {
        try { await access(item.readyFile); return; } catch {
          if (item.child.exitCode !== null) {
            await item.result;
            throw new Error('SQLite worker did not reach the barrier');
          }
          if (Date.now() > deadline) throw new Error('SQLite worker barrier timed out');
          await delay(5);
        }
      }
    }));
    await writeFile(releaseFile, 'go');
    return await Promise.race([
      Promise.all(children.map(item => item.result)),
      new Promise<never>((_resolve, reject) => {
        completionTimer = setTimeout(() => reject(new Error('SQLite workers did not complete')), 15_000);
      }),
    ]);
  } finally {
    if (completionTimer !== undefined) clearTimeout(completionTimer);
    for (const { child } of children) if (child.exitCode === null && child.signalCode === null) child.kill('SIGKILL');
  }
}

interface NativeDatabase { exec(sql: string): void; close(): void }
async function rawDatabase(filename: string): Promise<NativeDatabase> {
  const specifier = process.versions.bun ? 'bun:sqlite' : 'node:sqlite';
  const module = await import(specifier) as { Database?: new (filename: string) => NativeDatabase; DatabaseSync?: new (filename: string) => NativeDatabase };
  const Database = module.Database ?? module.DatabaseSync;
  assert.ok(Database);
  return new Database(filename);
}

test('SQLite can retry initialization after a missing directory is created', async () => {
  const db = await sandbox();
  const folder = join(db.directory, 'pending');
  const store = createSqliteStore({ filename: join(folder, 'db.sqlite') });
  try {
    await assert.rejects(store.init!());
    await mkdir(folder);
    await Promise.all([store.init!(), store.init!()]);
    assert.equal(await store.findAccessToken('unknown'), null);
  } finally { await store.close?.(); await db.close(); }
});

test('SQLite refuses access tokens already expired at the write boundary', async () => {
  const db = await sandbox();
  try {
    const store = await db.open(() => 50_000);
    await assert.rejects(store.saveAccessToken(accessToken()));
    assert.equal(await store.findAccessToken('access'), null);
  } finally { await db.close(); }
});

test('SQLite persists transaction/code/access/refresh records across close and reopen', async () => {
  const db = await sandbox();
  try {
    const first = await db.open();
    const scopes = ['read', 'write'];
    await first.saveAuthorizationTransaction(transaction({ scopes }));
    scopes.push('admin');
    const stored = await first.findAuthorizationTransaction('transaction');
    assert.deepEqual(stored!.scopes, ['read', 'write']);
    assert.ok(Object.isFrozen(stored) && Object.isFrozen(stored!.scopes));
    await first.close?.();
    const second = await db.open();
    assert.deepEqual((await second.findAuthorizationTransaction('transaction'))!.scopes, ['read', 'write']);
    assert.equal(await second.completeAuthorizationTransaction({ transactionHash: 'transaction', version: 'transaction-version', now: time, code: code() }), true);
    assert.equal(await second.redeemAuthorizationCode({ codeHash: 'code', version: 'code-version', now: time,
      accessToken: accessToken(), refreshToken: refreshToken() }), 'issued');
    await second.close?.();
    const third = await db.open();
    assert.equal(await third.findAuthorizationTransaction('transaction'), null);
    assert.deepEqual(await third.findAuthorizationCode('code'), code());
    assert.deepEqual(await third.findAccessToken('access'), accessToken());
    assert.deepEqual(await third.findRefreshToken('refresh'), refreshToken());
    if (process.platform !== 'win32') assert.equal((await stat(db.filename)).mode & 0o077, 0);
  } finally { await db.close(); }
});

test('SQLite uses commit-time clock and immutable versions for expiry and denial', async () => {
  const db = await sandbox();
  try {
    let now = time;
    const store = await db.open(() => now);
    await store.saveAuthorizationTransaction(transaction());
    assert.equal(await store.completeAuthorizationTransaction({ transactionHash: 'transaction', version: 'wrong', now: time, code: code() }), false);
    now = 10_000;
    assert.equal(await store.completeAuthorizationTransaction({ transactionHash: 'transaction', version: 'transaction-version', now: time, code: code() }), false);
    await store.saveAuthorizationTransaction(transaction({ transactionHash: 'denied', expiresAt: 20_000 }));
    assert.equal(await store.completeAuthorizationTransaction({ transactionHash: 'denied', version: 'transaction-version', now }), true);
    assert.equal(await store.completeAuthorizationTransaction({ transactionHash: 'denied', version: 'transaction-version', now, code: code({ expiresAt: 20_000, issuedAt: now }) }), false);
    assert.equal(await store.findAuthorizationCode('code'), null);
  } finally { await db.close(); }
});

test('SQLite rejects changed code bindings and rolls back collisions before consumption', async () => {
  const db = await sandbox();
  try {
    const store = await db.open();
    await saveCode(store);
    await store.saveAuthorizationTransaction(transaction({ transactionHash: 'second' }));
    const completion = { transactionHash: 'second', version: 'transaction-version', now: time };
    assert.equal(await store.completeAuthorizationTransaction({ ...completion, code: code({ codeHash: 'other', redirectUri: 'https://attacker.invalid' }) }), false);
    await assert.rejects(store.completeAuthorizationTransaction({ ...completion, code: code() }));
    assert.ok(await store.findAuthorizationTransaction('second'));
    await store.saveAccessToken(accessToken({ grantId: 'unrelated' }));
    const redemption = { codeHash: 'code', version: 'code-version', now: time };
    assert.equal(await store.redeemAuthorizationCode({ ...redemption, accessToken: accessToken({ tokenHash: 'wrong', tenantId: 'other' }) }), 'invalid');
    await assert.rejects(store.redeemAuthorizationCode({ ...redemption, accessToken: accessToken(), refreshToken: refreshToken() }));
    assert.equal(await store.findRefreshToken('refresh'), null);
    assert.equal(await store.redeemAuthorizationCode({ ...redemption, accessToken: accessToken({ tokenHash: 'retry' }), refreshToken: refreshToken() }), 'issued');
  } finally { await db.close(); }
});

test('SQLite rotation persists identical refresh scopes, narrowed access, fixed family expiry and replay revocation', async () => {
  const db = await sandbox();
  try {
    const store = await db.open();
    await saveFamily(store);
    const input = rotateInput();
    assert.equal(await store.rotateRefreshToken({ ...input, refreshToken: { ...input.refreshToken, scopes: ['read'] } }), 'invalid');
    assert.equal(await store.rotateRefreshToken({ ...input, refreshToken: { ...input.refreshToken, familyExpiresAt: 100_001 } }), 'invalid');
    assert.equal(await store.rotateRefreshToken(input), 'issued');
    await store.close?.();
    const reopened = await db.open();
    assert.deepEqual((await reopened.findAccessToken('access-next'))!.scopes, ['read']);
    assert.deepEqual((await reopened.findRefreshToken('refresh-next'))!.scopes, ['read', 'write']);
    assert.equal((await reopened.findRefreshToken('refresh-next'))!.familyExpiresAt, 100_000);
    assert.equal(await reopened.rotateRefreshToken({ ...rotateInput('attacker'), accessToken: accessToken({ tokenHash: 'attack', clientId: 'other', issuedAt: 4000 }) }), 'invalid');
    assert.ok(await reopened.findAccessToken('access-next'));
    // A consumed marker remains useful even after this refresh token's own TTL.
    assert.equal(await reopened.rotateRefreshToken({ ...rotateInput('replay'), now: 31_000,
      accessToken: accessToken({ tokenHash: 'replay', issuedAt: 31_000 }),
      refreshToken: refreshToken({ tokenHash: 'refresh-replay', version: 'replay-version', issuedAt: 31_000, expiresAt: 60_000 }) }), 'reused');
    await reopened.close?.();
    const afterReplay = await db.open();
    assert.equal(await afterReplay.findAccessToken('access'), null);
    assert.equal(await afterReplay.findAccessToken('access-next'), null);
    assert.equal(await afterReplay.rotateRefreshToken({ tokenHash: 'refresh-next', version: 'version-next', now: 5000,
      accessToken: accessToken({ tokenHash: 'revoked', issuedAt: 5000 }),
      refreshToken: refreshToken({ tokenHash: 'refresh-revoked', version: 'revoked-version', issuedAt: 5000 }) }), 'invalid');
  } finally { await db.close(); }
});

test('SQLite expiry, rotation collisions and explicit revocation isolate independent families', async () => {
  const db = await sandbox();
  try {
    const store = await db.open();
    await saveFamily(store);
    const input = rotateInput();
    assert.equal(await store.rotateRefreshToken({ ...input, now: 30_000 }), 'invalid');
    await store.saveAccessToken(accessToken({ tokenHash: input.accessToken.tokenHash, grantId: 'unrelated' }));
    await assert.rejects(store.rotateRefreshToken(input));
    assert.equal(await store.findRefreshToken(input.refreshToken.tokenHash), null);
    const retry = rotateInput('retry');
    assert.equal(await store.rotateRefreshToken(retry), 'issued');
    await store.saveAccessToken(accessToken({ tokenHash: 'other-family', grantId: 'other' }));
    await store.saveAccessToken(accessToken({ tokenHash: 'other-tenant', tenantId: 'other' }));
    await store.revokeGrant({ grantId: 'grant', clientId: 'client', tenantId: 'tenant' });
    assert.equal(await store.findAccessToken('access-retry'), null);
    assert.ok(await store.findAccessToken('other-family'));
    assert.ok(await store.findAccessToken('other-tenant'));
  } finally { await db.close(); }
});

test('SQLite rolls back consumption and both token inserts when COMMIT fails', async () => {
  const db = await sandbox();
  let raw: NativeDatabase | undefined;
  try {
    const store = await db.open();
    await saveCode(store);
    raw = await rawDatabase(db.filename);
    raw.exec(`PRAGMA foreign_keys=ON;
      CREATE TABLE test_fk_parent(id INTEGER PRIMARY KEY);
      CREATE TABLE test_fk_child(id INTEGER PRIMARY KEY, parent_id INTEGER REFERENCES test_fk_parent(id) DEFERRABLE INITIALLY DEFERRED);
      CREATE TRIGGER test_fail_commit AFTER INSERT ON oauth_access_tokens
      WHEN NEW.token_hash = 'fault-access' BEGIN INSERT INTO test_fk_child(parent_id) VALUES (999999); END;`);
    await assert.rejects(store.redeemAuthorizationCode({ codeHash: 'code', version: 'code-version', now: time,
      accessToken: accessToken({ tokenHash: 'fault-access' }), refreshToken: refreshToken() }));
    assert.equal(await store.findAccessToken('fault-access'), null);
    assert.equal(await store.findRefreshToken('refresh'), null);
    assert.equal(await store.redeemAuthorizationCode({ codeHash: 'code', version: 'code-version', now: time,
      accessToken: accessToken(), refreshToken: refreshToken() }), 'issued');
    const failed = rotateInput();
    await assert.rejects(store.rotateRefreshToken({ ...failed, accessToken: { ...failed.accessToken, tokenHash: 'fault-access' } }));
    assert.equal(await store.findRefreshToken('refresh-next'), null);
    assert.equal(await store.findAccessToken('fault-access'), null);
    assert.equal(await store.rotateRefreshToken(rotateInput('retry')), 'issued');
  } finally { raw?.close(); await db.close(); }
});

test('separate SQLite connections atomically consume one consent transaction', async () => {
  const db = await sandbox();
  try {
    const first = await db.open(); const second = await db.open();
    await first.saveAuthorizationTransaction(transaction());
    const results = await Promise.all([first, second].map((store, index) => store.completeAuthorizationTransaction({
      transactionHash: 'transaction', version: 'transaction-version', now: time, code: code({ codeHash: 'code-' + index }),
    })));
    assert.deepEqual(results, [true, false]);
  } finally { await db.close(); }
});

test('two real processes consume one authorization code and commit replay revocation', async () => {
  const db = await sandbox();
  try {
    const store = await db.open();
    await saveCode(store);
    const results = await race(db.directory, db.filename, ['a', 'b'].map(suffix => ({ operation: 'redeem' as const,
      input: { codeHash: 'code', version: 'code-version', now: time,
        accessToken: accessToken({ tokenHash: 'access-' + suffix }),
        refreshToken: refreshToken({ tokenHash: 'refresh-' + suffix }) } })));
    assert.deepEqual(results.map(item => item.result).sort(), ['issued', 'reused']);
    assert.equal(await store.findAccessToken('access-a'), null);
    assert.equal(await store.findAccessToken('access-b'), null);
    assert.equal([await store.findRefreshToken('refresh-a'), await store.findRefreshToken('refresh-b')].filter(Boolean).length, 1);
  } finally { await db.close(); }
});

crossRuntimeTest('Node.js and Bun processes race a refresh rotation against the same SQLite file', async () => {
  assert.ifError(probe.error);
  assert.equal(probe.status, 0, `${otherRuntime} --version failed (${probe.signal ?? probe.status})`);
  const db = await sandbox();
  try {
    const store = await db.open();
    await saveFamily(store);
    const results = await race(db.directory, db.filename, ['a', 'b'].map(suffix => ({ operation: 'rotate' as const, input: rotateInput(suffix) })), true);
    assert.deepEqual(results.map(item => item.result).sort(), ['issued', 'reused']);
    assert.deepEqual(results.map(item => item.bun).sort(), [false, true]);
    assert.equal(await store.findAccessToken('access'), null);
    assert.equal(await store.findAccessToken('access-a'), null);
    assert.equal(await store.findAccessToken('access-b'), null);
    assert.equal([await store.findRefreshToken('refresh-a'), await store.findRefreshToken('refresh-b')].filter(Boolean).length, 1);
  } finally { await db.close(); }
});

test('SQLite lifecycle is idempotent and rejects unsupported schema versions', async () => {
  const db = await sandbox();
  let raw: NativeDatabase | undefined;
  try {
    const store = await db.open();
    await store.close?.(); await store.close?.();
    await assert.rejects(store.findAccessToken('unknown'));
    raw = await rawDatabase(db.filename);
    raw.exec('UPDATE oauth_schema SET version=999 WHERE id=1');
    raw.close(); raw = undefined;
    await assert.rejects(db.open());
  } finally { raw?.close(); await db.close(); }
});

test('SQLite saves consent by subject/client/tenant/resource and preserves revocation across restart', async () => {
  const db = await sandbox();
  try {
    const first = await db.open();
    const key = { subjectId: 'alice', clientId: 'client', tenantId: 'tenant', resource: 'urn:api' };
    const originalScopes = ['read'];
    await first.saveConsent({ ...key, scopes: originalScopes, expiresAt: 50_000 });
    originalScopes.push('admin');
    assert.deepEqual((await first.findConsent(key))!.scopes, ['read']);
    for (const changed of [{ subjectId: 'bob' }, { clientId: 'other' }, { tenantId: 'other' }, { resource: 'urn:other' }]) {
      assert.equal(await first.findConsent({ ...key, ...changed }), null);
    }
    await first.saveConsent({ ...key, scopes: ['read', 'write'], expiresAt: 60_000, revokedAt: 4000 });
    await first.close?.();
    const second = await db.open();
    const saved = await second.findConsent(key);
    assert.ok(saved?.version);
    assert.deepEqual(saved, { ...key, scopes: ['read', 'write'], expiresAt: 60_000, revokedAt: 4000, version: saved.version });
    assert.ok(Object.isFrozen(saved) && Object.isFrozen(saved!.scopes));
  } finally { await db.close(); }
});

test('SQLite binds automatic approval to the exact consent revision even when scopes are unchanged', async () => {
  const db = await sandbox();
  try {
    const first = await db.open();
    const second = await db.open();
    const txn = transaction();
    const consent = { subjectId: txn.subjectId, clientId: txn.clientId, tenantId: 'tenant',
      resource: txn.resource, scopes: txn.scopes, expiresAt: 50_000 };
    await first.saveAuthorizationTransaction(txn);
    await first.saveConsent(consent);
    const previous = await first.findConsent(consent);
    assert.ok(previous?.version);
    await second.saveConsent(previous);
    const current = await first.findConsent(consent);
    assert.ok(current?.version);
    assert.notEqual(current.version, previous.version);
    const completion = { transactionHash: txn.transactionHash, version: txn.version, now: time, code: code() };
    assert.equal(await first.completeAuthorizationTransaction({
      ...completion, expectedConsentVersion: previous.version,
    }), false);
    assert.equal(await first.findAuthorizationCode('code'), null);
    assert.equal(await first.completeAuthorizationTransaction({
      ...completion, expectedConsentVersion: current.version,
    }), true);
  } finally { await db.close(); }
});

test('SQLite pruning retains consumed replay markers until the family and linked access tokens end', async () => {
  const db = await sandbox();
  try {
    let now = time;
    const store = await db.open(() => now);
    await saveCode(store);
    assert.equal(await store.redeemAuthorizationCode({ codeHash: 'code', version: 'code-version', now,
      accessToken: accessToken({ expiresAt: 200_000 }), refreshToken: refreshToken() }), 'issued');
    assert.equal(await store.rotateRefreshToken(rotateInput()), 'issued');
    const key = { subjectId: 'alice', clientId: 'client', tenantId: 'tenant', resource: 'urn:api' };
    await store.saveConsent({ ...key, scopes: ['read'], expiresAt: 5000 });
    await store.saveAuthorizationTransaction(transaction({ transactionHash: 'expired-pending' }));

    now = 31_000;
    await store.pruneExpired();
    assert.equal(await store.findAuthorizationTransaction('expired-pending'), null);
    assert.equal(await store.findConsent(key), null);
    assert.ok(await store.findRefreshToken('refresh'));
    assert.ok(await store.findAuthorizationCode('code'));
    assert.equal(await store.rotateRefreshToken({ ...rotateInput('replay'), now }), 'reused');
    assert.equal(await store.findAccessToken('access'), null);

    // Even the absolute family deadline cannot erase a replay tombstone while
    // an associated access credential is still within its lifetime.
    now = 110_000;
    await store.pruneExpired();
    assert.ok(await store.findRefreshToken('refresh'));
    assert.ok(await store.findAuthorizationCode('code'));
    assert.equal(await store.findAccessToken('access'), null);

    now = 200_000;
    await store.pruneExpired();
    assert.equal(await store.findRefreshToken('refresh'), null);
    assert.equal(await store.findRefreshToken('refresh-next'), null);
    assert.equal(await store.findAuthorizationCode('code'), null);
  } finally { await db.close(); }
});
