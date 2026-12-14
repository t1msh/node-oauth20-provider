import { createHash } from 'node:crypto';
import {
  TOKEN_HASH_ALGORITHM, TOKEN_HASH_ENCODING, TOKEN_HASH_TEXT_ENCODING,
} from './constants.ts';

/** Storage receives a digest, never the raw credential delivered to the client. */
export function hash(token: string): string {
  return createHash(TOKEN_HASH_ALGORITHM).update(token, TOKEN_HASH_TEXT_ENCODING).digest(TOKEN_HASH_ENCODING);
}
