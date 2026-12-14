import type { AccessTokenStore, AuthorizationCodeStore, RefreshTokenStore } from 'oauth20-provider/storage';
import { checkAccess } from './access.ts';
import { checkAuthorization } from './authorization.ts';
import { checkRefresh } from './refresh.ts';
import type { StorageAdapterTestOptions } from './contracts.ts';

/** Run in any test runner. Each invocation owns exactly one store, even on failure. */
export async function testStorageAdapter(options: StorageAdapterTestOptions): Promise<void> {
  const features = options.capabilities;
  if (!Array.isArray(features) || features.length < 1 || features.length > 3
    || features[0] !== 'accessToken' || (features.length >= 2 && features[1] !== 'authorizationCode')
    || (features.length === 3 && features[2] !== 'refreshToken')) {
    throw new TypeError('Expected accessToken, optionally followed by authorizationCode and refreshToken');
  }
  const store: AccessTokenStore = await options.createStore();
  try {
    await store.init?.();
    await checkAccess(store);
    if (features.length === 1) return;
    if (!supportsCodes(store)) throw new TypeError('AuthorizationCodeStore is required');
    await checkAuthorization(store);
    if (features.length === 2) return;
    if (!supportsRefresh(store)) throw new TypeError('RefreshTokenStore is required');
    await checkRefresh(store);
  } finally { await store.close?.(); }
}

function supportsCodes(store: AccessTokenStore): store is AuthorizationCodeStore {
  return 'redeemAuthorizationCode' in store && typeof store.redeemAuthorizationCode === 'function';
}

function supportsRefresh(store: AuthorizationCodeStore): store is RefreshTokenStore {
  return 'rotateRefreshToken' in store && typeof store.rotateRefreshToken === 'function';
}
