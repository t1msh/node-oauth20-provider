import type { OperationContext } from 'oauth20-provider/storage';
import type { Backend, Change, Outcome } from '../shared/atomic/contracts.ts';
import { COMMIT, READ } from './scripts.ts';
import type { RedisStoreOptions } from './types.ts';

export function createRedisBackend({ client, prefix = 'oauth20' }: RedisStoreOptions): Backend {
  if (typeof client?.sendCommand !== 'function') throw new TypeError('A connected Redis client is required');
  if (typeof prefix !== 'string' || !/^[a-zA-Z0-9._-]{1,128}$/.test(prefix)) {
    throw new TypeError('Invalid Redis prefix');
  }

  function run(script: string, keys: string[], args: string[]): Promise<unknown> {
    const names = keys.map(key => prefix + ':' + key);
    return client.sendCommand(['EVAL', script, String(names.length), ...names, ...args]);
  }

  async function initialize(): Promise<void> {
    const ready = await run("return type(redis.acl_check_cmd) == 'function' and 1 or 0", [], []);
    if (ready !== 1) throw new Error('Redis 7 or newer with scripting is required');
  }

  async function read(keys: string[]): Promise<(string | null)[]> {
    const values = await run(READ, keys, []);
    if (!Array.isArray(values) || values.length !== keys.length) throw new TypeError('Invalid Redis response');
    for (const value of values) {
      if (value !== null && typeof value !== 'string') throw new TypeError('Expected Redis string replies');
    }
    return values;
  }

  async function commit(change: Change, operation?: OperationContext): Promise<Outcome> {
    const { conditions, inserts, replacements } = change;
    const keys: string[] = [];
    const args = [String(conditions.length), String(inserts.length),
      String(change.expiresAt ?? 0), String(operation?.deadlineAt ?? 0)];
    for (const condition of conditions) {
      keys.push(condition.key);
      args.push(condition.expected ?? '');
    }
    for (const entry of [...inserts, ...replacements]) {
      keys.push(entry.key);
      args.push(entry.value, String(entry.retainUntil));
    }
    operation?.throwIfAborted();
    const result = await run(COMMIT, keys, args);
    if (result === 'committed' || result === 'conflict' || result === 'expired') return result;
    if (result === 'collision') throw new Error('Duplicate credential hash');
    if (result === 'permission') throw new Error('Missing Redis expiry permissions');
    if (result === 'cancelled') operation?.throwIfAborted();
    throw new Error('Redis rejected the credential update');
  }
  return { initialize, read, commit };
}
