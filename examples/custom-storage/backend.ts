import type { TokenBackend } from './store.ts';

/** Tiny local stand-in for an application's database. Keys are hashes and expiry is in epoch ms. */
export function createDemoBackend(): TokenBackend {
  const values = new Map<string, { value: string; expiresAt: number }>();
  return {
    async insertIfAbsent(key, value, expiresAt, operation) {
      operation?.throwIfAborted();
      if (expiresAt <= Date.now()) throw new Error('Token expired before insertion');
      if (values.has(key)) return false;
      values.set(key, { value, expiresAt });
      return true;
    },
    async get(key, operation) {
      operation?.throwIfAborted();
      const entry = values.get(key);
      if (!entry || entry.expiresAt <= Date.now()) return null;
      return entry.value;
    },
  };
}
