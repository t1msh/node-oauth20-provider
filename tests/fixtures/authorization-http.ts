import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import type { Server } from 'node:http';
import { createDemoApp } from '../../examples/express/app.ts';

export const password = 'http-demo-password';
export const redirectUri = 'https://client.example/callback?registered=kept';
export const verifier = 'a'.repeat(43);
const codeChallenge = createHash('sha256').update(verifier).digest('base64url');
export const state = 'state + / ? & <script> 雪';
export const publicClient = 'http-demo-public';

export function authorizationQuery(overrides: Record<string, string> = {}): string {
  return new URLSearchParams({ response_type: 'code', client_id: publicClient,
    redirect_uri: redirectUri, scope: 'read', state, code_challenge: codeChallenge,
    code_challenge_method: 'S256', ...overrides }).toString();
}

/** Isolate the demo's environment and use a different loopback port for each fixture. */
export async function startProvider(callback = redirectUri, loginEnabled = true) {
  const environment: Record<string, string | undefined> = {
    DEMO_CLIENT_ID: 'http-demo', DEMO_CLIENT_SECRET: 'http-secret',
    DEMO_USER_PASSWORD: loginEnabled ? password : undefined, DEMO_REDIRECT_URI: callback,
    OAUTH_SQLITE_PATH: undefined, DEMO_ISSUER: undefined,
  };
  const previous = Object.fromEntries(Object.keys(environment).map(key => [key, process.env[key]]));
  for (const [key, value] of Object.entries(environment)) {
    if (value === undefined) delete process.env[key]; else process.env[key] = value;
  }
  let demo: Awaited<ReturnType<typeof createDemoApp>>;
  try { demo = await createDemoApp(); } finally {
    for (const [key, value] of Object.entries(previous)) {
      if (value === undefined) delete process.env[key]; else process.env[key] = value;
    }
  }
  const listener = await new Promise<Server>((resolve, reject) => {
    const server = demo.app.listen(0, '127.0.0.1', error => error ? reject(error) : resolve(server));
    server.once('error', reject);
  });
  const address = listener.address();
  assert.ok(address && typeof address !== 'string');
  const base = `http://127.0.0.1:${address.port}`;
  async function close() {
    try {
      await new Promise<void>((resolve, reject) => listener.close(error => error ? reject(error) : resolve()));
    } finally { await demo.authorizationServer.close(); }
  }
  return { base, close };
}
