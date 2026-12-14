import type { AuthorizationServerOptions, ServerEndpoints } from '../types.ts';
import { DEFAULT_PATHS, METADATA_PATH } from './constants.ts';

/** Use a fixed public identifier. Never derive it from request headers or normalize its identity. */
function issuerPrefix(value: string | undefined): string {
  if (value === undefined) return '';
  if (typeof value !== 'string' || !/^https:\/\/[^/]/.test(value) || /[\s\\?#@\x00-\x1f\x7f]/.test(value)) {
    throw new TypeError('issuer must be an absolute HTTPS URL without userinfo, query or fragment');
  }
  const url = new URL(value);
  const start = value.indexOf('/', 'https://'.length);
  const path = start < 0 ? '' : value.slice(start);
  if (!url.hostname || path.includes('//') || (path && path !== url.pathname)) throw new TypeError('Invalid issuer path');
  return path.replace(/\/$/, '');
}

/** Paths must be literal and local, including when mounted behind a proxy. */
export function endpointPath(path: string): string {
  if (typeof path !== 'string' || !/^\/[A-Za-z0-9._~/-]*$/.test(path) || path.includes('//')
    || /\/\.{1,2}(?:\/|$)/.test(path)) {
    throw new TypeError('OAuth endpoint paths must be literal absolute paths');
  }
  return path;
}

/** A management endpoint must not silently skip a store capability check. */
function validateCapabilities(options: AuthorizationServerOptions): void {
  if (options.revocation !== undefined && typeof options.revocation !== 'boolean') {
    throw new TypeError('revocation must be a boolean');
  }
  if (options.revocation && typeof options.store.revokeGrant !== 'function') {
    throw new TypeError('Revocation requires store.revokeGrant');
  }
  if (options.refresh && (options.revocation || options.introspection)
    && typeof options.store.findActiveRefreshToken !== 'function') {
    throw new TypeError('Refresh token management requires store.findActiveRefreshToken');
  }
}

export function resolveEndpoints(options: AuthorizationServerOptions): ServerEndpoints {
  const prefix = issuerPrefix(options.issuer);
  const paths = options.endpointPaths ?? {};
  validateCapabilities(options);
  const endpoints: ServerEndpoints = {
    ...(options.device ? { deviceAuthorization: endpointPath(paths.deviceAuthorization ?? prefix + '/device_authorization') } : {}),
    token: endpointPath(paths.token ?? prefix + DEFAULT_PATHS.token),
    ...(options.issuer === undefined ? {} : { metadata: endpointPath(METADATA_PATH + prefix) }),
    ...(options.authorization ? { authorization: endpointPath(paths.authorization ?? prefix + DEFAULT_PATHS.authorization) } : {}),
    ...(options.revocation ? { revocation: endpointPath(paths.revocation ?? prefix + DEFAULT_PATHS.revocation) } : {}),
    ...(options.introspection ? { introspection: endpointPath(paths.introspection ?? prefix + DEFAULT_PATHS.introspection) } : {}),
  };
  const enabled = Object.values(endpoints);
  if (new Set(enabled).size !== enabled.length) throw new TypeError('OAuth endpoint paths must be distinct');
  return Object.freeze(endpoints);
}

export function introspectionClients(options: AuthorizationServerOptions): readonly string[] {
  if (options.introspection === undefined) return Object.freeze([]);
  const ids = options.introspection?.clientIds;
  if (!Array.isArray(ids) || !ids.length) throw new TypeError('Introspection requires explicit clientIds');
  for (const id of ids) {
    if (typeof id !== 'string' || !id.trim()) throw new TypeError('Invalid introspection client ID');
  }
  return Object.freeze([...new Set<string>(ids)]);
}
