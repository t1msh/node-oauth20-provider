import { readFile, writeFile, access } from 'node:fs/promises';
import { setTimeout as delay } from 'node:timers/promises';
import { createSqliteStore } from '../../adapters/storage/sqlite/store.ts';
import type { RefreshTokenStore } from '../../src/index.ts';

type Work =
  | { operation: 'complete'; input: Parameters<RefreshTokenStore['completeAuthorizationTransaction']>[0] }
  | { operation: 'redeem'; input: Parameters<RefreshTokenStore['redeemAuthorizationCode']>[0] }
  | { operation: 'rotate'; input: Parameters<RefreshTokenStore['rotateRefreshToken']>[0] };

const [filename, readyFile, releaseFile, workFile] = process.argv.slice(2);
if (!filename || !readyFile || !releaseFile || !workFile) throw new Error('Missing SQLite worker arguments');
const work = JSON.parse(await readFile(workFile, 'utf8')) as Work;
const store = createSqliteStore({ filename, clock: () => work.input.now, busyTimeoutMs: 5000 });
try {
  await store.init?.();
  await writeFile(readyFile, 'ready');
  const deadline = Date.now() + 10_000;
  while (true) {
    try { await access(releaseFile); break; } catch {
      if (Date.now() > deadline) throw new Error('SQLite worker barrier timeout');
      await delay(5);
    }
  }
  const result = work.operation === 'complete'
    ? await store.completeAuthorizationTransaction(work.input)
    : work.operation === 'redeem'
      ? await store.redeemAuthorizationCode(work.input)
      : await store.rotateRefreshToken(work.input);
  console.log(JSON.stringify({ result, bun: Boolean(process.versions.bun) }));
} finally { await store.close?.(); }
