import type { ExtensionStore, ConsentStore, ManagedRefreshTokenStore, OperationContext } from 'oauth20-provider/storage';

export interface AtomicStore extends ManagedRefreshTokenStore, ConsentStore, ExtensionStore {
  init(operation?: OperationContext): Promise<void>;
  close(operation?: OperationContext): Promise<void>;
}

export interface Entry {
  readonly key: string;
  readonly value: string;
  readonly retainUntil: number;
}

export interface Condition {
  readonly key: string;
  readonly expected: string | null;
}

/** Check the read set before checking unique keys. A concurrent redemption is a replay. */
export interface Change {
  readonly conditions: readonly Condition[];
  readonly inserts: readonly Entry[];
  readonly replacements: readonly Entry[];
  readonly expiresAt?: number;
}

export type Outcome = 'committed' | 'conflict' | 'expired';

export interface Backend {
  initialize(): Promise<void>;
  /** One snapshot, results in the same order as the requested keys. */
  read(keys: string[]): Promise<(string | null)[]>;
  /** Compare, check uniqueness and expiry, then persist the entire change atomically. */
  commit(change: Change, operation?: OperationContext): Promise<Outcome>;
}
