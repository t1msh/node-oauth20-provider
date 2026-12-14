import { DEFAULT_REFRESH_FAMILY_TTL_SECONDS, DEFAULT_REFRESH_TTL_SECONDS, MAX_LIFETIME_SECONDS } from '../constants.ts';
import { lifetime } from '../internal.ts';
import type { RefreshTokenServerOptions, DeviceRefreshServerOptions } from '../types.ts';
import type { RefreshConfiguration } from './contracts.ts';
import { REFRESH_REQUIRED_STORE_METHODS } from './constants.ts';

/** Only flows authenticated by a resource owner can start a refresh family. */
function validateRefreshSupport(options: RefreshTokenServerOptions | DeviceRefreshServerOptions): void {
  if (!options.refresh || (!options.authorization && !options.device)) throw new TypeError('Refresh requires authorization-code support or device flow');
}

/** Rotation and initial issuance need atomic capabilities on the shared token store. */
function validateRefreshStore(options: RefreshTokenServerOptions | DeviceRefreshServerOptions): void {
  const store = options.store;
  for (const name of REFRESH_REQUIRED_STORE_METHODS) {
    if (typeof store[name] !== 'function') throw new TypeError('RefreshTokenStore is required');
  }
}

/** Resolve lifetimes only after enabled support and storage capabilities are checked. */
export function resolveRefreshConfiguration(options: RefreshTokenServerOptions | DeviceRefreshServerOptions): RefreshConfiguration {
  validateRefreshSupport(options);
  validateRefreshStore(options);
  const familyTtl = lifetime(options.refresh.familyTtl ?? DEFAULT_REFRESH_FAMILY_TTL_SECONDS, MAX_LIFETIME_SECONDS);
  return Object.freeze({
    ...(options.issuer === undefined ? {} : { issuer: options.issuer }),
    familyTtl,
    tokenTtl: lifetime(options.refresh.tokenTtl ?? Math.min(DEFAULT_REFRESH_TTL_SECONDS, familyTtl), familyTtl),
  });
}
