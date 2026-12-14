import type { AccessTokenStore, AuthorizationCodeStore, RefreshTokenStore } from 'oauth20-provider/storage';

type Access = readonly ['accessToken'];
type Code = readonly [...Access, 'authorizationCode'];
type Refresh = readonly [...Code, 'refreshToken'];
export type StorageCapabilities = Access | Code | Refresh;

interface Suite<Features extends StorageCapabilities, Store> {
  readonly capabilities: Features;
  /** Return an isolated store for this run. The suite calls init and close when provided. */
  createStore(): Store | Promise<Store>;
}

export type StorageAdapterTestOptions =
  | Suite<Access, AccessTokenStore>
  | Suite<Code, AuthorizationCodeStore>
  | Suite<Refresh, RefreshTokenStore>;
