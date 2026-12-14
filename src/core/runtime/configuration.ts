import { DEFAULT_ACCESS_TOKEN_TTL_SECONDS, DEFAULT_OPERATION_TIMEOUT_MS,
  DEFAULT_SHUTDOWN_TIMEOUT_MS, MAX_LIFETIME_SECONDS } from '../constants.ts';
import { lifetime } from '../internal.ts';
import { dpopConfiguration } from '../dpop/configuration.ts';
import { deviceConfiguration } from '../device/configuration.ts';
import { configuredResources } from '../resources.ts';
import { validateTimeout } from '../operation.ts';
import { resolveAuthorizationConfiguration } from '../authorization/configuration.ts';
import { resolveRefreshConfiguration } from '../refresh/configuration.ts';
import { resolveEndpoints, introspectionClients } from '../management/configuration.ts';
import type { AuthorizationServerOptions } from '../types.ts';
import type { ServerConfiguration } from './contracts.ts';

/** A server must bind issued tokens to an explicit resource audience. */
function validateResource(resource: string): void {
  if (!resource || typeof resource !== 'string') throw new TypeError('resource is required');
}

/** JavaScript hosts must provide the required access methods even without TypeScript. */
function validateAccessStore(options: AuthorizationServerOptions): void {
  if (typeof options.store?.saveAccessToken !== 'function' || typeof options.store?.findAccessToken !== 'function') {
    throw new TypeError('AccessTokenStore is required');
  }
}

/** Validate enabled grants and resolve all lifetimes once at server creation. */
export function resolveServerConfiguration(options: AuthorizationServerOptions): ServerConfiguration {
  validateResource(options.resource);
  validateAccessStore(options);
  const maximum = lifetime(options.maxAccessTokenTtl ?? DEFAULT_ACCESS_TOKEN_TTL_SECONDS, MAX_LIFETIME_SECONDS);
  const endpoints = resolveEndpoints(options);
  return Object.freeze({
    issuer: options.issuer, endpoints,
    dpop: dpopConfiguration(options, endpoints.token),
    device: deviceConfiguration(options),
    introspectionClients: introspectionClients(options),
    ...(options.refresh ? { refresh: resolveRefreshConfiguration(options) } : {}),
    ...(options.authorization ? { authorization: resolveAuthorizationConfiguration(options) } : {}),
    resource: options.resource,
    resources: configuredResources(options.resource, options.resources),
    accessTokenTtlSeconds: lifetime(options.accessTokenTtl ?? Math.min(DEFAULT_ACCESS_TOKEN_TTL_SECONDS, maximum), maximum),
    maxAccessTokenTtlSeconds: maximum,
    operationTimeoutMs: validateTimeout(options.operationTimeoutMs ?? DEFAULT_OPERATION_TIMEOUT_MS),
    shutdownTimeoutMs: validateTimeout(options.shutdownTimeoutMs ?? DEFAULT_SHUTDOWN_TIMEOUT_MS),
  });
}
