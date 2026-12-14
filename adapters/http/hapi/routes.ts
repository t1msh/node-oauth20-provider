import type { Request, ResponseToolkit, ServerRoute } from '@hapi/hapi';
import { OAuthError } from '../../../src/core/errors.ts';
import { errorResponse } from '../../../src/protocol/response.ts';
import type { OperationRunner } from '../../../src/core/operation.ts';
import type { AuthorizationIdentity } from '../../../src/core/types.ts';
import { DEFAULT_AUTHORIZATION_PATH, DEFAULT_DECISION_PATH, FORM_BODY_LIMIT, FORM_MEDIA_TYPE } from '../shared/constants.ts';
import type { FormEndpoint } from '../shared/contracts.ts';
import type { HapiAuthorizationOptions, HapiDecisionOptions } from './contracts.ts';
import type { HapiAdapterRuntime } from './runtime.ts';
import { decodeBody, requestHeaders, requestQuery } from '../shared/request.ts';
import { consentResponse, httpResponse, identityRequired, payloadFailure } from './response.ts';
import { consentChallenge } from '../shared/response.ts';
import { responseClosed, validateDecisionContentType } from './validation.ts';

/** Hapi buffers unparsed bytes and owns reception timeouts before handler execution. */
function rawFormPayload() {
  return { parse: false as const, output: 'data' as const, allow: FORM_MEDIA_TYPE,
    maxBytes: FORM_BODY_LIMIT, failAction: payloadFailure };
}

export function formRoute(runtime: HapiAdapterRuntime, endpoint: FormEndpoint, path: string): ServerRoute {
  return { method: 'POST', path, options: { auth: false, payload: rawFormPayload() }, handler: submit };

  function submit(request: Request, h: ResponseToolkit) {
    async function issue(scope: OperationRunner) {
      const body = decodeBody(request.payload ?? '');
      const context = await runtime.readContext(request, scope);
      const result = await runtime.server[endpoint]({ method: request.method.toUpperCase(), headers: requestHeaders(request.raw.req), body,
        ...runtime.coreOptions(scope), ...(context === undefined ? {} : { context }) });
      return httpResponse(h, result);
    }
    return runtime.dispatch({ request, h, endpoint: 'token', operation: issue });
  }
}

export function authorizationRoute(runtime: HapiAdapterRuntime, options: HapiAuthorizationOptions): ServerRoute {
  return { method: 'GET', path: options.path ?? runtime.server.endpoints.authorization ?? DEFAULT_AUTHORIZATION_PATH, handler: authorization };

  function authorization(request: Request, h: ResponseToolkit) {
    // Hapi also routes HEAD to GET. Only GET may create an authorization transaction.
    if (request.method !== 'get') return httpResponse(h, errorResponse(new OAuthError('invalid_request'), 'token'));
    async function authorize(scope: OperationRunner) {
      function readIdentity(): AuthorizationIdentity | null | Promise<AuthorizationIdentity | null> {
        return options.getIdentity(request, scope.context);
      }
      const identity = await scope.read(readIdentity);
      if (!identity) return identityRequired(h);
      const context = await runtime.readContext(request, scope);
      const result = await runtime.server.authorize({ query: requestQuery(request.raw.req.url ?? ''), identity,
        ...runtime.coreOptions(scope), ...(context === undefined ? {} : { context }) });
      if (responseClosed(request)) return h.abandon;
      if (!consentChallenge(result)) return httpResponse(h, result);
      const challenge = result;
      function renderConsent() { return options.renderConsent(challenge, request, h, scope.context); }
      // Rendering can perform host side effects; await its known outcome.
      return consentResponse(h, await scope.write(renderConsent));
    }
    return runtime.dispatch({ request, h, endpoint: 'token', operation: authorize });
  }
}

export function decisionRoute(runtime: HapiAdapterRuntime, options: HapiDecisionOptions): ServerRoute {
  return { method: 'POST', path: options.path ?? DEFAULT_DECISION_PATH,
    options: { payload: rawFormPayload() }, handler: decision };

  function decision(request: Request, h: ResponseToolkit) {
    async function decide(scope: OperationRunner) {
      validateDecisionContentType(request);
      const body = decodeBody(request.payload ?? '');
      function readIdentity(): AuthorizationIdentity | null | Promise<AuthorizationIdentity | null> {
        return options.getIdentity(request, scope.context);
      }
      const identity = await scope.read(readIdentity);
      if (!identity) return identityRequired(h);
      const context = await runtime.readContext(request, scope);
      const result = await runtime.server.decide({ body, identity, ...runtime.coreOptions(scope),
        ...(context === undefined ? {} : { context }) });
      return httpResponse(h, result);
    }
    return runtime.dispatch({ request, h, endpoint: 'token', operation: decide });
  }
}
