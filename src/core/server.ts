import { errorResponse, response } from '../protocol/response.ts';
import { deviceHandlers } from './device/handlers.ts';
import { metadataResponse } from './management/metadata.ts';
import { handleIntrospection, handleRevocation, managementError } from './management/endpoints.ts';
import { createTelemetry } from './telemetry.ts';
import { createServerClock } from './runtime/clock.ts';
import { resolveServerConfiguration } from './runtime/configuration.ts';
import { snapshotOptions } from './runtime/options.ts';
import { ServerRuntime } from './runtime/executor.ts';
import { handleAuthorization, handleDecision, handleReady } from './runtime/authorization-handlers.ts';
import { TokenEndpointHandler } from './token/endpoint.ts';
import { authenticateBearer } from './token/authenticate-bearer.ts';
import type { RuntimeParameters } from './runtime/contracts.ts';
import type { AuthorizationDecisionRequest, AuthorizationRequest, AuthorizationResult, AuthorizationServer,
  AuthorizationServerOptions, ExtensionRequirements, AuthContext, BearerRequest, HttpResponse, OperationOptions, ShutdownOptions, TokenRequest } from './types.ts';

/** Assembles the provider; protocol handling and lifecycle have explicit modules. */
export function createAuthorizationServer<T extends AuthorizationServerOptions>(
  options: T & ExtensionRequirements<T>,
): AuthorizationServer;
export function createAuthorizationServer(input: AuthorizationServerOptions): AuthorizationServer {
  const options = snapshotOptions(input);
  const parameters: RuntimeParameters = { options, configuration: resolveServerConfiguration(options),
    clock: createServerClock(options.clock ?? Date.now), telemetry: createTelemetry(options.logger) };
  const runtime = new ServerRuntime(parameters);
  const { issuer, endpoints } = parameters.configuration;
  const discovery = metadataResponse(parameters.configuration);

  function metadata(): HttpResponse { return discovery; }
  async function revoke(request: TokenRequest): Promise<HttpResponse> {
    if (!endpoints.revocation) return response(404, {});
    try { return await runtime.run({ name: 'revoke', request, handler: handleRevocation }); }
    catch (error) { return managementError(error, 'revoke'); }
  }
  async function introspect(request: TokenRequest): Promise<HttpResponse> {
    if (!endpoints.introspection) return response(404, {});
    try { return await runtime.run({ name: 'introspect', request, handler: handleIntrospection }); }
    catch (error) { return managementError(error, 'introspect'); }
  }

  function ready(request: OperationOptions = {}): Promise<void> {
    return runtime.run({ name: 'ready', request, handler: handleReady });
  }
  function close(request: ShutdownOptions = {}): Promise<void> { return runtime.close(request); }

  async function token(request: TokenRequest): Promise<HttpResponse> {
    const handler = new TokenEndpointHandler();
    try { return await runtime.run({ name: 'token', request, handler: handler.handle.bind(handler) }); }
    catch (error) { return errorResponse(error, 'token', handler.basicAuthentication); }
  }
  function authenticate(request: BearerRequest): Promise<AuthContext> {
    return runtime.run({ name: 'authenticate', request, handler: authenticateBearer });
  }
  async function authorize(request: AuthorizationRequest): Promise<AuthorizationResult> {
    try { return await runtime.run({ name: 'authorize', request, handler: handleAuthorization }); }
    catch (error) { return errorResponse(error, 'token'); }
  }
  async function decide(request: AuthorizationDecisionRequest): Promise<HttpResponse> {
    try { return await runtime.run({ name: 'decide', request, handler: handleDecision }); }
    catch (error) { return errorResponse(error, 'token'); }
  }
  function resourceError(error: unknown): HttpResponse { return errorResponse(error, 'resource'); }

  return { ...deviceHandlers(runtime, !!parameters.configuration.device), issuer, endpoints, metadata, revoke, introspect, ready, close, token, authenticate, authorize, decide, resourceError };
}
