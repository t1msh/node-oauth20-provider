import express from 'express';
import type { RequestHandler } from 'express';
import type { AuthorizationServer } from '../../../src/core/types.ts';
import { DEFAULT_OPERATION_TIMEOUT_MS } from '../../../src/core/constants.ts';
import { validateTimeout } from '../../../src/core/operation.ts';
import { FORM_BODY_LIMIT, FORM_MEDIA_TYPE } from '../shared/constants.ts';
import type {
  AuthorizationMiddlewareOptions, BearerMiddlewareOptions, DecisionMiddlewareOptions,
  ExpressMiddleware, ExpressMiddlewareOptions,
} from './contracts.ts';
import { createAuthorizationHandler } from './handlers/authorization.ts';
import { createBearerHandler } from './handlers/bearer.ts';
import { createDecisionHandler } from './handlers/decision.ts';
import { createFormHandler } from './handlers/form.ts';
import { send } from './response.ts';
import { AdapterRuntime } from './runtime.ts';

export type {
  AuthorizationMiddlewareOptions, BearerMiddlewareOptions, DecisionMiddlewareOptions,
  ExpressMiddleware, ExpressMiddlewareOptions, OAuthLocals,
} from './contracts.ts';

/** Express supplies transport details; OAuth decisions stay in the server. */
export function createExpressMiddleware(
  server: AuthorizationServer, options: ExpressMiddlewareOptions = {},
): ExpressMiddleware {
  const timeoutMs = validateTimeout(options.operationTimeoutMs ?? DEFAULT_OPERATION_TIMEOUT_MS);
  const runtime = new AdapterRuntime({ server, timeoutMs, getContext: options.getContext });
  const parseForm = express.raw({ type: FORM_MEDIA_TYPE, limit: FORM_BODY_LIMIT });

  function bearer(settings: BearerMiddlewareOptions = {}): RequestHandler {
    return createBearerHandler(runtime, settings);
  }
  function authorization(settings: AuthorizationMiddlewareOptions): RequestHandler {
    return createAuthorizationHandler(runtime, settings);
  }
  function decision(settings: DecisionMiddlewareOptions): RequestHandler {
    return createDecisionHandler(runtime, parseForm, settings);
  }

  const metadata: RequestHandler = function metadata(request, response) {
    if (request.method !== 'GET' && request.method !== 'HEAD') {
      response.setHeader('Allow', 'GET, HEAD');
      response.status(405).end();
      return;
    }
    send(response, server.metadata());
  };
  return {
    metadata, bearer, authorization, decision,
    deviceAuthorization: createFormHandler(runtime, parseForm, 'deviceAuthorization'),
    token: createFormHandler(runtime, parseForm, 'token'),
    revoke: createFormHandler(runtime, parseForm, 'revoke'),
    introspect: createFormHandler(runtime, parseForm, 'introspect'),
  };
}
