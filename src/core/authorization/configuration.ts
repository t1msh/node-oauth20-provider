import {
  DEFAULT_CODE_TTL_SECONDS, DEFAULT_CONSENT_TTL_SECONDS, DEFAULT_TRANSACTION_TTL_SECONDS,
  MAX_AUTHORIZATION_TTL_SECONDS, MAX_LIFETIME_SECONDS,
} from '../constants.ts';
import { lifetime } from '../internal.ts';
import type { AuthorizationCodeServerOptions, RefreshTokenServerOptions } from '../types.ts';
import type { AuthorizationConfiguration } from './contracts.ts';
import { AUTHORIZATION_REQUIRED_STORE_METHODS } from './constants.ts';

/** Reject a missing atomic capability at construction, before accepting requests. */
function validateAuthorizationStore(options: AuthorizationCodeServerOptions | RefreshTokenServerOptions): void {
  const store = options.store;
  for (const name of AUTHORIZATION_REQUIRED_STORE_METHODS) {
    if (typeof store[name] !== 'function') throw new TypeError('AuthorizationCodeStore is required');
  }
}

/** Consent persistence is optional. When present it must support both reads and writes. */
function validateConsentStore(options: AuthorizationCodeServerOptions | RefreshTokenServerOptions): void {
  const consent = options.authorization.consentStore;
  if (consent !== undefined && (typeof consent?.findConsent !== 'function' || typeof consent?.saveConsent !== 'function')) {
    throw new TypeError('ConsentStore is required');
  }
}

export function resolveAuthorizationConfiguration(
  options: AuthorizationCodeServerOptions | RefreshTokenServerOptions,
): AuthorizationConfiguration {
  validateAuthorizationStore(options);
  validateConsentStore(options);
  const config = options.authorization;
  return Object.freeze({
    ...(options.issuer === undefined ? {} : { issuer: options.issuer }),
    sharedConsent: Object.is(options.store, config.consentStore),
    transactionTtl: lifetime(config.transactionTtl ?? DEFAULT_TRANSACTION_TTL_SECONDS, MAX_AUTHORIZATION_TTL_SECONDS),
    codeTtl: lifetime(config.codeTtl ?? DEFAULT_CODE_TTL_SECONDS, MAX_AUTHORIZATION_TTL_SECONDS),
    consentTtl: lifetime(config.consentTtl ?? DEFAULT_CONSENT_TTL_SECONDS, MAX_LIFETIME_SECONDS),
  });
}
