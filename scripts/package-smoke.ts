import assert from 'node:assert/strict';
import { createHash, randomBytes } from 'node:crypto';
import { execFile, spawn } from 'node:child_process';
import { cp, mkdtemp, readFile, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { checkInstalledFiles, checkPackage } from './check-package.ts';

const run = promisify(execFile);
const execute = (command: string, args: string[], cwd: string) => run(command, args, {
  cwd, timeout: 60_000, killSignal: 'SIGKILL', maxBuffer: 2 * 1024 * 1024,
});
const request = (url: string, init: RequestInit = {}) => fetch(url, { ...init, signal: AbortSignal.timeout(10_000) });
const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const temporary = await mkdtemp(join(tmpdir(), 'oauth-package-'));
const consumer = join(temporary, 'consumer');
const runtimes = [
  { name: 'Node.js', binary: process.versions.bun ? 'node' : process.execPath, bun: false },
  { name: 'Bun', binary: process.env.BUN_BINARY ?? 'bun', bun: true },
] as const;

async function verifyManagement(url: string, token: string): Promise<void> {
  const discovery = await request(url + '/.well-known/oauth-authorization-server', {
    headers: { 'X-Forwarded-Host': 'ignored.example' },
  });
  assert.equal(discovery.status, 200);
  const metadata = await discovery.json() as Record<string, string>;
  assert.equal(metadata.issuer, 'https://auth.example');
  assert.equal(metadata.introspection_endpoint, 'https://auth.example/introspect');
  assert.equal(metadata.revocation_endpoint, 'https://auth.example/revoke');
  const headers = { 'Content-Type': 'application/x-www-form-urlencoded',
    Authorization: 'Basic ' + Buffer.from('smoke-client:smoke-secret').toString('base64') };
  const form = { method: 'POST', headers, body: new URLSearchParams({ token }).toString() };
  const unauthorized = await request(url + '/introspect', { ...form, headers: { 'Content-Type': headers['Content-Type'] } });
  assert.equal(unauthorized.status, 401);
  const active = await request(url + '/introspect', form);
  assert.equal(active.status, 200);
  const claims = await active.json() as Record<string, unknown>;
  assert.equal(claims.active, true);
  assert.equal(claims.client_id, 'smoke-client');
  assert.equal(claims.iss, metadata.issuer);
  const duplicate = await request(url + '/revoke', { ...form, body: form.body + '&token=other' });
  assert.equal(duplicate.status, 400);
  assert.equal((await request(url + '/revoke', form)).status, 200);
  assert.deepEqual(await (await request(url + '/introspect', form)).json(), { active: false });
  assert.equal((await request(url + '/resource', { headers: { Authorization: 'Bearer ' + token } })).status, 401);
}

async function verifyAuthorizationExample(url: string): Promise<void> {
  const verifier = randomBytes(32).toString('base64url');
  const state = randomBytes(16).toString('hex');
  const authorizationQuery = new URLSearchParams({ client_id: 'smoke-client-public', response_type: 'code',
    redirect_uri: 'https://client.example/callback', code_challenge_method: 'S256',
    code_challenge: createHash('sha256').update(verifier).digest('base64url'), scope: 'read', state });
  const start = await request(url + '/authorize?' + authorizationQuery, { redirect: 'manual' });
  assert.equal(start.status, 303);
  const cookie = start.headers.get('set-cookie')!.split(';')[0]!;
  const loginPath = start.headers.get('location');
  assert.match(loginPath ?? '', /^\/login\?attempt=[\w-]{43}$/);
  const login = await request(url + loginPath, { headers: { Cookie: cookie } });
  const field = (html: string, name: string): string => {
    const match = new RegExp('name="' + name + '" value="([^"]+)"').exec(html);
    assert.ok(match?.[1], 'Expected form field: ' + name);
    return match[1];
  };
  const loggedIn = await request(url + '/login', { method: 'POST', redirect: 'manual', headers: {
    Cookie: cookie, 'Content-Type': 'application/x-www-form-urlencoded',
  }, body: new URLSearchParams({ csrf_token: field(await login.text(), 'csrf_token'), password: 'smoke-user-password' }) });
  assert.equal(loggedIn.status, 303);
  const authenticatedCookie = loggedIn.headers.get('set-cookie')!.split(';')[0]!;
  assert.notEqual(authenticatedCookie, cookie);
  const consent = await request(url + loggedIn.headers.get('location'), { headers: { Cookie: authenticatedCookie } });
  const html = await consent.text();
  const approved = await request(url + '/decision', { method: 'POST', redirect: 'manual', headers: {
    Cookie: authenticatedCookie, 'Content-Type': 'application/x-www-form-urlencoded',
  }, body: new URLSearchParams({ transaction_id: field(html, 'transaction_id'),
    csrf_token: field(html, 'csrf_token'), decision: 'approve' }) });
  assert.equal(approved.status, 302);
  const callback = new URL(approved.headers.get('location')!);
  assert.equal(callback.searchParams.get('state'), state);
  assert.equal(callback.searchParams.get('iss'), 'https://auth.example');
  const exchangeBody = new URLSearchParams({ grant_type: 'authorization_code', client_id: 'smoke-client-public',
    code: callback.searchParams.get('code')!, redirect_uri: 'https://client.example/callback', code_verifier: verifier });
  const exchanged = await request(url + '/token', { method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body: exchangeBody });
  assert.equal(exchanged.status, 200);
  const pair = await exchanged.json() as { access_token: string; refresh_token: string };
  assert.equal(typeof pair.refresh_token, 'string');
  const userToken = pair.access_token;
  const userResource = await request(url + '/resource', { headers: { Authorization: 'Bearer ' + userToken } });
  assert.equal(userResource.status, 200);
  assert.equal((await userResource.json() as { subjectId: string }).subjectId, 'demo-user');
  const refreshBody = new URLSearchParams({ grant_type: 'refresh_token', client_id: 'smoke-client-public', refresh_token: pair.refresh_token });
  const rotated = await request(url + '/token', { method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body: refreshBody });
  assert.equal(rotated.status, 200);
  const rotatedPair = await rotated.json() as { access_token: string; refresh_token: string };
  assert.notEqual(rotatedPair.refresh_token, pair.refresh_token);
  assert.equal((await request(url + '/resource', { headers: { Authorization: 'Bearer ' + rotatedPair.access_token } })).status, 200);
  const reused = await request(url + '/token', { method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body: refreshBody });
  assert.equal(reused.status, 400);
  assert.equal((await reused.json() as { error: string }).error, 'invalid_grant');
  assert.equal((await request(url + '/resource', { headers: { Authorization: 'Bearer ' + rotatedPair.access_token } })).status, 401);
}

async function example(runtime: typeof runtimes[number], entry: string, authorization = true): Promise<void> {
  const child = spawn(runtime.binary, [entry], { cwd: consumer, stdio: ['ignore', 'pipe', 'pipe'],
    env: { ...process.env, PORT: '0', DEMO_CLIENT_ID: 'smoke-client', DEMO_CLIENT_SECRET: 'smoke-secret',
      DEMO_USER_PASSWORD: 'smoke-user-password', DEMO_REDIRECT_URI: 'https://client.example/callback',
      DEMO_ISSUER: 'https://auth.example',
      OAUTH_SQLITE_PATH: join(temporary, `demo-${runtime.name}-${entry.includes('dist/') ? 'js' : 'ts'}.sqlite`) } });
  const exited = new Promise<{ code: number | null; signal: NodeJS.Signals | null }>((resolveExit, reject) => {
    child.once('error', reject);
    child.once('exit', (code, signal) => resolveExit({ code, signal }));
  });
  // Attach immediately: a failed spawn must not create an unhandled rejection.
  void exited.catch(() => {});
  let output = '';
  let errors = '';
  child.stderr.on('data', chunk => { errors += String(chunk); });
  try {
    const url = await new Promise<string>((resolveReady, reject) => {
      const timer = setTimeout(() => reject(new Error('Example startup timeout: ' + errors)), 10_000);
      child.once('error', error => { clearTimeout(timer); reject(error); });
      child.once('exit', code => { clearTimeout(timer); reject(new Error(`Example exited early (${code}): ${errors}`)); });
      child.stdout.on('data', chunk => {
        output += String(chunk);
        const match = /http:\/\/127\.0\.0\.1:\d+/.exec(output);
        if (match) { clearTimeout(timer); resolveReady(match[0]); }
      });
    });
    const issued = await request(url + '/token', { method: 'POST', headers: {
      'Content-Type': 'application/x-www-form-urlencoded',
      Authorization: 'Basic ' + Buffer.from('smoke-client:smoke-secret').toString('base64'),
    }, body: 'grant_type=client_credentials&scope=read' });
    assert.equal(issued.status, 200);
    const body = await issued.json() as { access_token: string };
    const resource = await request(url + '/resource', { headers: { Authorization: 'Bearer ' + body.access_token } });
    assert.equal(resource.status, 200);
    assert.equal((await resource.json() as { clientId: string }).clientId, 'smoke-client');
    await verifyManagement(url, body.access_token);
    if (authorization) await verifyAuthorizationExample(url);
    assert.equal(child.exitCode, null, 'Example exited before graceful shutdown');
    assert.equal(child.signalCode, null);
    child.kill('SIGTERM');
    const deadline = setTimeout(() => child.kill('SIGKILL'), 10_000);
    const { code, signal } = await exited.finally(() => clearTimeout(deadline));
    assert.equal(code, 0, `Example shutdown: ${String(signal)} ${errors}`);
    console.log(`${runtime.name}: ${entry} SQLite / discovery / token / resource / introspection / revocation / shutdown${authorization ? " / login / PKCE / refresh / replay" : ""} OK`);
  } finally {
    if (child.exitCode === null && child.signalCode === null) child.kill('SIGKILL');
    await exited.catch(() => {});
  }
}

try {
  const supplied = process.argv[2];
  let tarball: string;
  if (supplied) tarball = resolve(supplied);
  else {
    const packed = await execute('npm', ['pack', '--json', '--ignore-scripts', '--pack-destination', temporary,
      '--cache', join(temporary, 'cache')], root);
    const report = join(temporary, 'pack.json');
    await writeFile(report, packed.stdout);
    tarball = await checkPackage(report);
  }
  await cp(join(root, 'tests/fixtures/package-consumer'), consumer, { recursive: true });
  await execute('npm', ['install', '--offline', '--ignore-scripts', '--no-audit', '--no-fund',
    '--package-lock=false', '--cache', join(temporary, 'cache'), tarball], consumer);
  const expected = JSON.parse(await readFile(join(root, 'package.json'), 'utf8'));
  const installed = join(consumer, 'node_modules/oauth20-provider');
  await checkInstalledFiles(installed);
  const manifest = JSON.parse(await readFile(join(installed, 'package.json'), 'utf8'));
  for (const key of ['name', 'version', 'private', 'exports', 'engines', 'dependencies', 'peerDependencies', 'peerDependenciesMeta']) {
    assert.deepEqual(manifest[key], expected[key], 'Installed package differs from the checkout in ' + key);
  }
  // All examples must resolve the installed tarball, including when a different local dist exists.
  await cp(join(root, 'examples'), join(consumer, 'examples'), { recursive: true });
  await cp(join(root, 'dist/examples'), join(consumer, 'dist/examples'), { recursive: true });
  for (const runtime of runtimes) {
    await execute(runtime.binary, ['examples/device/run.ts'], consumer);
    await execute(runtime.binary, ['core-only.ts'], consumer);
    console.log(`${runtime.name}: core, Fetch and storage imports work without framework peers or database drivers`);
  }
  // Supply optional framework peers, test drivers and development types offline.
  await symlink(join(root, 'node_modules/pg'), join(consumer, 'node_modules/pg'), 'dir');
  await symlink(join(root, 'node_modules/@redis'), join(consumer, 'node_modules/@redis'), 'dir');
  await symlink(join(root, 'node_modules/express'), join(consumer, 'node_modules/express'), 'dir');
  await symlink(join(root, 'node_modules/fastify'), join(consumer, 'node_modules/fastify'), 'dir');
  await symlink(join(root, 'node_modules/@hapi'), join(consumer, 'node_modules/@hapi'), 'dir');
  await symlink(join(root, 'node_modules/joi'), join(consumer, 'node_modules/joi'), 'dir');
  await symlink(join(root, 'node_modules/@types'), join(consumer, 'node_modules/@types'), 'dir');
  await execute(join(root, 'node_modules/.bin/tsc'), ['--project', 'tsconfig.json'], consumer);
  if (process.env.OAUTH_TEST_POSTGRES_URL || process.env.OAUTH_TEST_REDIS_URL) {
    const prefix = 'consumer-' + randomBytes(16).toString('hex');
    const [node, bun] = runtimes;
    await execute(node.binary, ['shared-storage.ts', 'issue', prefix], consumer);
    await execute(bun.binary, ['shared-storage.ts', 'revoke', prefix], consumer);
    await execute(node.binary, ['shared-storage.ts', 'verify', prefix], consumer);
    console.log('Installed package: Node.js issuance, Bun revocation and Node.js verification OK');
  }
  for (const runtime of runtimes) {
    const result = await execute(runtime.binary, ['consumer.ts'], consumer);
    const actual = JSON.parse(result.stdout.trim()) as { bun: boolean; version: string };
    assert.equal(actual.bun, runtime.bun);
    console.log(`${runtime.name} ${actual.version}: installed package imports, types and persistence OK`);
    await execute(runtime.binary, ['examples/custom-storage/run.ts'], consumer);
    await execute(runtime.binary, ['dist/examples/custom-storage/run.js'], consumer);
    console.log(`${runtime.name}: custom storage contract and client credentials OK`);
    await execute(runtime.binary, ['dist/examples/device/run.js'], consumer);
    console.log(`${runtime.name}: device authorization, audience selection and DPoP OK`);
    await execute(runtime.binary, ['examples/fetch/run.ts'], consumer);
    await execute(runtime.binary, ['dist/examples/fetch/run.js'], consumer);
    console.log(`${runtime.name}: Fetch request and protected resource OK`);
    await example(runtime, 'examples/express/server.ts');
    await example(runtime, 'dist/examples/express/server.js');
    for (const framework of ['hapi', 'fastify']) {
      await example(runtime, `examples/${framework}/server.ts`, false);
      await example(runtime, `dist/examples/${framework}/server.js`, false);
    }
  }
  console.log(`Package ${manifest.version}: all smoke checks passed`);
} finally {
  await rm(temporary, { recursive: true, force: true });
}
