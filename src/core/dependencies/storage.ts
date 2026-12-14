import type { AccessTokenStore, AuthorizationCodeStore, ConsentStore, ManagedRefreshTokenStore,
  RefreshTokenStore, RevocableTokenStore } from '../types.ts';
import { storageOperations, reportReplay } from './storage-operations.ts';
import type { OperationBindings } from './contracts.ts';

/** Lifecycle methods run once on the original store, outside individual request scopes. */
export function bindAccessStore(store: AccessTokenStore, bindings: OperationBindings): RevocableTokenStore {
  const { read, write } = storageOperations(bindings);
  return {
    revokeGrant(grant) {
      return write(function revoke(operation) {
        if (!store.revokeGrant) throw new TypeError('Revocation requires store.revokeGrant');
        return store.revokeGrant(grant, operation);
      });
    },
    findAccessToken(hash) {
      return read(function find(operation) { return store.findAccessToken(hash, operation); });
    },
    saveAccessToken(record) {
      return write(function save(operation) { return store.saveAccessToken(record, operation); });
    },
  };
}

export function bindCodeStore(store: AuthorizationCodeStore, bindings: OperationBindings): AuthorizationCodeStore & RevocableTokenStore {
  const { read, write } = storageOperations(bindings);
  return {
    ...bindAccessStore(store, bindings),
    saveAuthorizationTransaction(record) {
      return write(function save(operation) { return store.saveAuthorizationTransaction(record, operation); });
    },
    findAuthorizationTransaction(hash) {
      return read(function find(operation) { return store.findAuthorizationTransaction(hash, operation); });
    },
    completeAuthorizationTransaction(input) {
      return write(function complete(operation) { return store.completeAuthorizationTransaction(input, operation); });
    },
    findAuthorizationCode(hash) {
      return read(function find(operation) { return store.findAuthorizationCode(hash, operation); });
    },
    async redeemAuthorizationCode(input) {
      const result = await write(function redeem(operation) { return store.redeemAuthorizationCode(input, operation); });
      if (result === 'reused') reportReplay(bindings, input.accessToken, 'authorization_code');
      return result;
    },
  };
}

export function bindRefreshStore(store: RefreshTokenStore, bindings: OperationBindings): ManagedRefreshTokenStore {
  const { read, write } = storageOperations(bindings);
  return {
    ...bindCodeStore(store, bindings),
    findActiveRefreshToken(hash) {
      return read(function find(operation) {
        if (!store.findActiveRefreshToken) throw new TypeError('Missing active refresh token lookup');
        return store.findActiveRefreshToken(hash, operation);
      });
    },
    findRefreshToken(hash) {
      return read(function find(operation) { return store.findRefreshToken(hash, operation); });
    },
    async rotateRefreshToken(input) {
      const result = await write(function rotate(operation) { return store.rotateRefreshToken(input, operation); });
      if (result === 'reused') reportReplay(bindings, input.accessToken, 'refresh_token');
      return result;
    },
  };
}

export function bindConsentStore(store: ConsentStore, bindings: OperationBindings): ConsentStore {
  const { read, write } = storageOperations(bindings);
  return {
    findConsent(key) {
      return read(function find(operation) { return store.findConsent(key, operation); });
    },
    saveConsent(record) {
      return write(function save(operation) { return store.saveConsent(record, operation); });
    },
  };
}
