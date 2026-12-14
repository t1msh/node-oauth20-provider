import type { FastifyReply, FastifyRequest } from 'fastify';
import type { FormEndpoint } from '../../shared/contracts.ts';
import type { OperationRunner } from '../../../../src/core/operation.ts';
import type { FastifyOAuthHandler } from '../contracts.ts';
import type { FastifyRuntime } from '../runtime.ts';
import { requestHeaders } from '../../shared/request.ts';
import { invalidBody, send } from '../response.ts';

export function createFormHandler(runtime: FastifyRuntime, endpoint: FormEndpoint): FastifyOAuthHandler {
  return async function handleForm(request: FastifyRequest, reply: FastifyReply): Promise<void> {
    async function issue(scope: OperationRunner): Promise<void> {
      if (request.body !== undefined && typeof request.body !== 'string') { invalidBody(reply); return; }
      const context = await runtime.readContext(request, scope);
      const result = await runtime.server[endpoint]({ method: request.method, headers: requestHeaders(request.raw),
        body: typeof request.body === 'string' ? request.body : '', ...runtime.coreOptions(scope),
        ...(context === undefined ? {} : { context }) });
      send(reply, result);
    }
    await runtime.dispatch(request, reply, issue);
  };
}
