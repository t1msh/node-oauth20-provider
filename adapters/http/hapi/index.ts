import type { ServerRoute } from '@hapi/hapi';
import type { AuthorizationServer } from '../../../src/core/types.ts';
import { DEFAULT_OPERATION_TIMEOUT_MS } from '../../../src/core/constants.ts';
import { validateTimeout } from '../../../src/core/operation.ts';
import type { HapiAdapter, HapiAdapterOptions, HapiAuthorizationOptions, HapiBearerOptions, HapiDecisionOptions, HapiRouteOptions } from './contracts.ts';
import { HapiAdapterRuntime } from './runtime.ts';
import { authorizationRoute, decisionRoute, formRoute } from './routes.ts';
import { httpResponse } from './response.ts';
import { bearerPreHandler } from './bearer.ts';

export type {
  HapiAdapter, HapiAdapterOptions, HapiAuthorizationOptions, HapiBearerOptions, HapiConsentValue,
  HapiContextProvider, HapiDecisionOptions, HapiIdentityProvider, HapiOAuthAppState, HapiOAuthRequest, HapiRouteOptions,
} from './contracts.ts';

/** Native route builders preserve wire input and keep framework code outside the core. */
export function createHapiAdapter(server: AuthorizationServer, options: HapiAdapterOptions = {}): HapiAdapter {
  const timeoutMs = validateTimeout(options.operationTimeoutMs ?? DEFAULT_OPERATION_TIMEOUT_MS);
  const runtime = new HapiAdapterRuntime({ server, timeoutMs, getContext: options.getContext });
  function token(settings: HapiRouteOptions = {}) {
    return formRoute(runtime, 'token', settings.path ?? server.endpoints.token);
  }
  function deviceAuthorization(settings: HapiRouteOptions = {}) {
    if (!server.endpoints.deviceAuthorization) throw new TypeError('Device flow is disabled');
    return formRoute(runtime, 'deviceAuthorization', settings.path ?? server.endpoints.deviceAuthorization);
  }
  function revoke(settings: HapiRouteOptions = {}) {
    if (!server.endpoints.revocation) throw new TypeError('Revocation is disabled');
    return formRoute(runtime, 'revoke', settings.path ?? server.endpoints.revocation);
  }
  function introspect(settings: HapiRouteOptions = {}) {
    if (!server.endpoints.introspection) throw new TypeError('Introspection is disabled');
    return formRoute(runtime, 'introspect', settings.path ?? server.endpoints.introspection);
  }
  function metadata(settings: HapiRouteOptions = {}): ServerRoute {
    if (!server.endpoints.metadata) throw new TypeError('Metadata requires an issuer');
    return { method: 'GET', path: settings.path ?? server.endpoints.metadata, options: { auth: false },
      handler(_request, h) { return httpResponse(h, server.metadata()); } };
  }
  function authorization(settings: HapiAuthorizationOptions) { return authorizationRoute(runtime, settings); }
  function decision(settings: HapiDecisionOptions) { return decisionRoute(runtime, settings); }
  function bearer(settings: HapiBearerOptions = {}) { return bearerPreHandler(runtime, settings); }
  return { token, deviceAuthorization, metadata, revoke, introspect, authorization, decision, bearer };
}
