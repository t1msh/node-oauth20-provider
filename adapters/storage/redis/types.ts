import type { AtomicStore } from '../shared/atomic/contracts.ts';

/** Structural subset of a connected @redis/client instance with string replies. */
export interface RedisClient {
  sendCommand(args: string[]): Promise<unknown>;
}
export interface RedisStoreOptions {
  readonly client: RedisClient;
  /** A dedicated namespace on one Redis primary. Default "oauth20". */
  readonly prefix?: string;
}
export type RedisStore = AtomicStore;
