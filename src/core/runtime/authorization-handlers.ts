import { OAuthError } from '../errors.ts';
import { errorResponse } from '../../protocol/response.ts';
import { createFlowRuntime } from './flows.ts';
import type { AuthorizationDecisionRequest, AuthorizationRequest, AuthorizationResult, HttpResponse, OperationOptions } from '../types.ts';
import type { HandlerParameters } from './contracts.ts';

export async function handleAuthorization({ request, execution }: HandlerParameters<AuthorizationRequest>): Promise<AuthorizationResult> {
  const { authorization } = createFlowRuntime(execution);
  return authorization ? authorization.authorize({ ...request, context: execution.context })
    : errorResponse(new OAuthError('unsupported_response_type'), 'token');
}

export async function handleDecision({ request, execution }: HandlerParameters<AuthorizationDecisionRequest>): Promise<HttpResponse> {
  const { authorization } = createFlowRuntime(execution);
  return authorization ? authorization.decide({ ...request, context: execution.context })
    : errorResponse(new OAuthError('invalid_request'), 'token');
}

export async function handleReady(_parameters: HandlerParameters<OperationOptions>): Promise<void> {}
