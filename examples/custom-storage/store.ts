import type { AccessTokenRecord, AccessTokenStore, OperationContext } from 'oauth20-provider/storage';

/** A host-provided key/value backend. The conditional insert must be atomic. */
export interface TokenBackend {
  insertIfAbsent(key: string, value: string, expiresAt: number, operation?: OperationContext): Promise<boolean>;
  get(key: string, operation?: OperationContext): Promise<string | null>;
}

export function createCustomStore(backend: TokenBackend): AccessTokenStore {
  return {
    async saveAccessToken(record, operation) {
      operation?.throwIfAborted();
      const saved = await backend.insertIfAbsent(record.tokenHash, JSON.stringify(record), record.expiresAt, operation);
      if (!saved) throw new Error('Duplicate token hash');
    },
    async findAccessToken(hash, operation) {
      operation?.throwIfAborted();
      const value = await backend.get(hash, operation);
      return value === null ? null : JSON.parse(value) as AccessTokenRecord;
    },
  };
}
