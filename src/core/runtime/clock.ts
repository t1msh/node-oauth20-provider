import type { ServerClock } from './contracts.ts';
import type { ClockSource } from '../types.ts';

/** Credential timestamps must be safe epoch milliseconds. */
function validateClockValue(value: number): void {
  if (!Number.isSafeInteger(value) || value < 0) throw new TypeError('Invalid clock');
}

export function createServerClock(readTime: ClockSource = Date.now): ServerClock {
  function now(): number {
    const value = readTime();
    validateClockValue(value);
    return value;
  }
  function observedTime(): number | undefined {
    try { return now(); } catch { return undefined; }
  }
  function timestamp(): number {
    return observedTime() ?? Date.now();
  }
  return { now, observedTime, timestamp };
}
