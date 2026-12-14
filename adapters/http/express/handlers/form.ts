import type { RequestHandler } from 'express';
import type { FormEndpoint } from '../../shared/contracts.ts';
import type { OperationRunner } from '../../../../src/core/operation.ts';
import type { AdapterRuntime } from '../runtime.ts';
import { requestHeaders } from '../../shared/request.ts';
import { invalidBody, send } from '../response.ts';
import { bodyTooLarge, rawForm } from '../validation.ts';

export function createFormHandler(runtime: AdapterRuntime, parseForm: RequestHandler, endpoint: FormEndpoint): RequestHandler {
  return function handleForm(request, response, next): void {
    let body: string;
    function formParsed(error?: unknown): void {
      if (error !== undefined && error !== null) { invalidBody(response, bodyTooLarge(error)); return; }
      // Mount before express.urlencoded/json: objects cannot preserve duplicates.
      const raw = rawForm(request);
      if (raw === undefined) { invalidBody(response); return; }
      body = raw;
      void runtime.dispatch({ request, response, next, operation: submit });
    }

    async function submit(scope: OperationRunner): Promise<void> {
      const context = await runtime.readContext(request, scope);
      const result = await runtime.server[endpoint]({
        ...runtime.coreOptions(scope), method: request.method, headers: requestHeaders(request),
        body,
        ...(context === undefined ? {} : { context }),
      });
      send(response, result);
    }

    parseForm(request, response, formParsed);
  };
}
