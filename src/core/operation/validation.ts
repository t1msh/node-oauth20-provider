import { MAX_TIMEOUT_MS } from '../constants.ts';

/** Reject invalid delays rather than allowing setTimeout to clamp them to 1 ms. */
export function validateTimeout(value: number): number {
  if (!Number.isSafeInteger(value) || value <= 0 || value > MAX_TIMEOUT_MS) {
    throw new TypeError('Invalid operation timeout');
  }
  return value;
}
