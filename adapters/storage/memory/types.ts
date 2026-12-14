import type { AccessTokenRecord, AuthorizationCodeRecord, AuthorizationTransaction, RefreshTokenRecord } from 'oauth20-provider/storage';

export interface ConsumableRecord<T> {
  readonly record: T;
  consumed: boolean;
}

/** All state belongs to one adapter instance; repositories share this transaction boundary. */
export interface MemoryStoreState {
  readonly extensions: Map<string, import('../shared/atomic/contracts.ts').Entry>;
  readonly tokens: Map<string, AccessTokenRecord>;
  readonly transactions: Map<string, ConsumableRecord<AuthorizationTransaction>>;
  readonly codes: Map<string, ConsumableRecord<AuthorizationCodeRecord>>;
  readonly refreshTokens: Map<string, ConsumableRecord<RefreshTokenRecord>>;
  readonly revokedGrants: Set<string>;
  closed: boolean;
}
