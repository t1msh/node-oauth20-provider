import type { AuthorizationCodeOptions, AuthorizationServerOptions } from '../types.ts';

function snapshotAuthorization(input: AuthorizationCodeOptions): AuthorizationCodeOptions {
  const { consentStore, transactionTtl, codeTtl, consentTtl } = input;
  return Object.freeze({
    ...(consentStore !== undefined && { consentStore }),
    ...(transactionTtl !== undefined && { transactionTtl }),
    ...(codeTtl !== undefined && { codeTtl }),
    ...(consentTtl !== undefined && { consentTtl }),
  });
}

/** Read the declared options once, including inherited getters. Repositories keep their live data. */
export function snapshotOptions(input: AuthorizationServerOptions): AuthorizationServerOptions {
  const { clients, authenticateClient, policy, authorization, refresh, store, device, issuer, resource,
    resources, endpointPaths, dpop, revocation, introspection, clock, logger, accessTokenTtl,
    maxAccessTokenTtl, operationTimeoutMs, shutdownTimeoutMs } = input;
  // The discriminated grant/store pairs come from the same input and are checked at setup.
  return Object.freeze({
    clients: Object.freeze({ findClient: clients.findClient.bind(clients) }),
    authenticateClient: authenticateClient.bind(input),
    store, device, issuer, resource, resources, endpointPaths, dpop, revocation, introspection,
    clock: clock?.bind(input), logger, accessTokenTtl, maxAccessTokenTtl, operationTimeoutMs, shutdownTimeoutMs,
    authorization: authorization && snapshotAuthorization(authorization),
    refresh: refresh && Object.freeze({ tokenTtl: refresh.tokenTtl, familyTtl: refresh.familyTtl }),
    policy,
  }) as AuthorizationServerOptions;
}
