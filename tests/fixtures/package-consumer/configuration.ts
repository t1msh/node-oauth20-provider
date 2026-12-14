import { createAuthorizationServer } from 'oauth20-provider';
import type { BaseServerOptions } from 'oauth20-provider';
import type { AccessTokenStore, AuthorizationCodeStore, RefreshTokenStore } from 'oauth20-provider/storage';
import { testStorageAdapter } from 'oauth20-provider/testing';

// Compile against the installed declarations, including configurations that must be rejected.
declare const base: BaseServerOptions;
declare const access: AccessTokenStore;
declare const codes: AuthorizationCodeStore;
declare const refresh: RefreshTokenStore;

createAuthorizationServer({ ...base, store: access });
createAuthorizationServer({ ...base, store: codes, authorization: {} });
createAuthorizationServer({ ...base, store: refresh, authorization: {}, refresh: {} });
// @ts-expect-error Public revocation requires a grant revocation method.
createAuthorizationServer({ ...base, store: access, revocation: true });
// @ts-expect-error Introspection of refresh tokens requires a separate active-token lookup.
createAuthorizationServer({ ...base, store: refresh, authorization: {}, refresh: {}, introspection: { clientIds: ['api'] } });
// @ts-expect-error Code exchange needs atomic transaction and redemption operations.
createAuthorizationServer({ ...base, store: access, authorization: {} });
// @ts-expect-error A code-only repository cannot perform refresh rotation.
createAuthorizationServer({ ...base, store: codes, authorization: {}, refresh: {} });
// @ts-expect-error Enabling device flow requires a DeviceStore.
createAuthorizationServer({ ...base, store: access, device: { verificationUri: 'https://auth.example/activate' } });
// @ts-expect-error DPoP needs atomic replay protection.
createAuthorizationServer({ ...base, issuer: 'https://auth.example', store: access, dpop: {} });
// @ts-expect-error Refresh requires a user-authorized grant.
createAuthorizationServer({ ...base, store: refresh, refresh: {} });
// @ts-expect-error The contract suite requires the declared capabilities.
testStorageAdapter({ createStore() { return access; }, capabilities: ['accessToken', 'authorizationCode'] });
