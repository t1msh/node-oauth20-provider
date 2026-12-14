import type { RequestHandler } from 'express';
import type { OperationRunner } from '../../../../src/core/operation.ts';
import type { AuthorizationIdentity } from '../../../../src/core/types.ts';
import { DECISION_METHOD } from '../../shared/constants.ts';
import type { DecisionMiddlewareOptions } from '../contracts.ts';
import type { AdapterRuntime } from '../runtime.ts';
import { identityRequired, invalidBody, send } from '../response.ts';
import { bodyTooLarge, rawForm } from '../validation.ts';

export function createDecisionHandler(
  runtime: AdapterRuntime, parseForm: RequestHandler, settings: DecisionMiddlewareOptions,
): RequestHandler {
  return function decision(request, response, next): void {
    let body: string;
    if (request.method !== DECISION_METHOD) { invalidBody(response); return; }

    function formParsed(error?: unknown): void {
      if (error) { invalidBody(response, bodyTooLarge(error)); return; }
      const raw = rawForm(request);
      if (raw === undefined) { invalidBody(response); return; }
      body = raw;
      void runtime.dispatch({ request, response, next, operation: decide });
    }

    async function decide(scope: OperationRunner): Promise<void> {
      function readIdentity(): AuthorizationIdentity | null | Promise<AuthorizationIdentity | null> {
        return settings.getIdentity(request, scope.context);
      }
      const identity = await scope.read(readIdentity);
      if (!identity) { identityRequired(response); return; }
      const context = await runtime.readContext(request, scope);
      const result = await runtime.server.decide({ body, identity,
        ...runtime.coreOptions(scope), ...(context === undefined ? {} : { context }) });
      send(response, result);
    }

    parseForm(request, response, formParsed);
  };
}
