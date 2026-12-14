/** Lifetime limits are server configuration; zero never means an immortal token. */
export function lifetime(value: number, maximum: number): number {
  if (!Number.isSafeInteger(value) || value <= 0 || value > maximum) {
    throw new TypeError('Invalid token lifetime');
  }
  return value;
}
