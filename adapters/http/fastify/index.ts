import type { FastifyInstance, FastifyReply, FastifyRequest, FastifyError, preHandlerAsyncHookHandler } from 'fastify';
import type { AuthorizationServer } from 'oauth20-provider';
import { OAuthError } from '../../../src/core/errors.ts';
import { DEFAULT_OPERATION_TIMEOUT_MS } from '../../../src/core/constants.ts';
import { validateTimeout } from '../../../src/core/operation.ts';
import { DEFAULT_AUTHORIZATION_PATH, DEFAULT_DECISION_PATH, FORM_BODY_LIMIT } from '../shared/constants.ts';
import type { FastifyAdapter, FastifyAdapterOptions, FastifyBearerOptions } from './contracts.ts';
import { createAuthorizationHandler } from './handlers/authorization.ts';
import { createBearerHandler } from './handlers/bearer.ts';
import { createDecisionHandler } from './handlers/decision.ts';
import { createFormHandler } from './handlers/form.ts';
import { invalidBody, send } from './response.ts';
import { FastifyRuntime } from './runtime.ts';
import { decodeBody } from '../shared/request.ts';
import { bodyTooLarge, parserError, routePath } from './validation.ts';

export type { FastifyAdapter, FastifyAdapterOptions, FastifyAuthorizationOptions, FastifyBearerOptions,
  FastifyContextProvider } from './contracts.ts';

/** Native Fastify routes and hooks; OAuth parsing remains encapsulated in this plugin. */
export function createFastifyAdapter(server: AuthorizationServer, options: FastifyAdapterOptions = {}): FastifyAdapter {
  const timeoutMs = validateTimeout(options.operationTimeoutMs ?? DEFAULT_OPERATION_TIMEOUT_MS);
  const runtime = new FastifyRuntime({ server, timeoutMs, getContext: options.getContext });
  const { endpoints } = server;
  const tokenPath = routePath(options.tokenPath ?? endpoints.token);
  const authorizationPath = routePath(options.authorizationPath ?? endpoints.authorization ?? DEFAULT_AUTHORIZATION_PATH);
  const decisionPath = routePath(options.decisionPath ?? DEFAULT_DECISION_PATH);
  const authorization = options.authorization;
  if (endpoints.metadata && (tokenPath !== endpoints.token
    || (authorization && endpoints.authorization && authorizationPath !== endpoints.authorization))) {
    throw new TypeError('Configure public OAuth paths in endpointPaths when discovery is enabled');
  }

  async function plugin(instance: FastifyInstance): Promise<void> {
    // The normal register boundary isolates these parsers from host routes and sibling plugins.
    instance.removeAllContentTypeParsers();
    function parseRawBody(_request: FastifyRequest, body: Buffer,
      done: (error: Error | null, value?: unknown) => void): void {
      try { done(null, decodeBody(body)); }
      catch { done(new OAuthError('invalid_request')); }
    }
    instance.addContentTypeParser('*', { parseAs: 'buffer', bodyLimit: FORM_BODY_LIMIT }, parseRawBody);
    async function begin(request: FastifyRequest, reply: FastifyReply): Promise<void> { runtime.begin(request, reply); }
    async function responseFinished(request: FastifyRequest): Promise<void> { runtime.responseFinished(request); }
    function errorHandler(error: FastifyError, request: FastifyRequest, reply: FastifyReply): void {
      if (parserError(error) || error instanceof OAuthError && error.code === 'invalid_request') invalidBody(reply, bodyTooLarge(error));
      else send(reply, server.resourceError(error));
      runtime.finish(request);
    }
    instance.addHook('onRequest', begin);
    instance.addHook('onResponse', responseFinished);
    instance.setErrorHandler(errorHandler);
    instance.post(tokenPath, { bodyLimit: FORM_BODY_LIMIT }, createFormHandler(runtime, 'token'));
    if (endpoints.deviceAuthorization) {
      instance.post(endpoints.deviceAuthorization, { bodyLimit: FORM_BODY_LIMIT }, createFormHandler(runtime, 'deviceAuthorization'));
    }
    if (endpoints.revocation) {
      instance.post(endpoints.revocation, { bodyLimit: FORM_BODY_LIMIT }, createFormHandler(runtime, 'revoke'));
    }
    if (endpoints.introspection) {
      instance.post(endpoints.introspection, { bodyLimit: FORM_BODY_LIMIT }, createFormHandler(runtime, 'introspect'));
    }
    if (endpoints.metadata) {
      instance.get(endpoints.metadata, function metadata(_request, reply) { send(reply, server.metadata()); });
    }
    if (authorization) {
      instance.get(authorizationPath, { exposeHeadRoute: false }, createAuthorizationHandler(runtime, authorization));
      instance.post(decisionPath, { bodyLimit: FORM_BODY_LIMIT }, createDecisionHandler(runtime, authorization));
    }
  }

  function bearer(settings: FastifyBearerOptions = {}): preHandlerAsyncHookHandler {
    return createBearerHandler(runtime, settings);
  }
  return { plugin, bearer };
}
