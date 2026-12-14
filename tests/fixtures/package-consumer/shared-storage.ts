import assert from 'node:assert/strict';
import { readFile, writeFile } from 'node:fs/promises';
import { Pool } from 'pg';
import { createClient } from '@redis/client';
import { createAuthorizationServer } from 'oauth20-provider';
import { createFetchAdapter } from 'oauth20-provider/fetch';
import { createPostgresStore } from 'oauth20-provider/postgres';
import { createRedisStore } from 'oauth20-provider/redis';
import type { ManagedRefreshTokenStore } from 'oauth20-provider/storage';

const [phase, prefix] = process.argv.slice(2);
assert.ok(prefix);
const issuer = 'https://auth.example';
const authorization = 'Basic ' + Buffer.from('service:fixture').toString('base64');

async function verify(store: ManagedRefreshTokenStore, file: string): Promise<void> {
  const core = createAuthorizationServer({
    store, issuer, resource: 'urn:shared', revocation: true, introspection: { clientIds: ['service'] },
    clients: { async findClient(id) {
      return id !== 'service' ? null : { id, type: 'confidential', grantTypes: ['client_credentials'],
        scopes: ['read'], authenticationMethods: ['client_secret_basic'] };
    } },
    async authenticateClient(_client, candidate) { return candidate === 'fixture'; },
  });
  const oauth = createFetchAdapter(core);
  async function submit(path: string, fields: Record<string, string>) {
    const response = await oauth.fetch(new Request(issuer + path, {
      method: 'POST', headers: { authorization }, body: new URLSearchParams(fields),
    }));
    assert.equal(response.status, 200);
    return await response.json() as Record<string, unknown>;
  }
  try {
    await core.ready();
    if (phase === 'issue') {
      const issued = await submit('/token', { grant_type: 'client_credentials', scope: 'read' });
      assert.ok(typeof issued.access_token === 'string');
      await writeFile(file, issued.access_token, { mode: 0o600 });
      return;
    }
    const token = await readFile(file, 'utf8');
    const status = await submit('/introspect', { token });
    if (phase === 'revoke') {
      assert.equal(status.active, true);
      assert.equal(status.scope, 'read');
      await submit('/revoke', { token });
    } else {
      assert.equal(phase, 'verify');
      assert.deepEqual(status, { active: false });
    }
  } finally { await core.close(); }
}

const connectionString = process.env.OAUTH_TEST_POSTGRES_URL;
if (connectionString) {
  const pool = new Pool({ connectionString, connectionTimeoutMillis: 3000 });
  try { await verify(createPostgresStore({ pool }), 'postgres.token'); }
  finally { await pool.end(); }
}
const url = process.env.OAUTH_TEST_REDIS_URL;
if (url) {
  const socket = { reconnectStrategy: false as const };
  const client = createClient(url.startsWith('/') ? { socket: { ...socket, path: url } } : { url, socket });
  await client.connect();
  try { await verify(createRedisStore({ client, prefix }), 'redis.token'); }
  finally { await client.close(); }
}
