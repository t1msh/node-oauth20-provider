import { randomUUID } from 'node:crypto';
import { response } from '../../protocol/response.ts';
import { equalAuthorizationSecret } from '../authorization/primitives.ts';
import { validateAuthorizationIdentity } from '../authorization/validation.ts';
import { OAuthError } from '../errors.ts';
import type { HandlerParameters } from '../runtime/contracts.ts';
import type { DeviceDecisionRequest, DeviceVerificationRequest, HttpResponse } from '../types.ts';
import { MAX_ATTEMPTS } from './constants.ts';
import { deviceStorage } from './storage.ts';
import { confirmation, currentClient, isLiveDevice, sameServer, userDigest } from './validation.ts';

async function pending({ request, execution }: HandlerParameters<DeviceVerificationRequest>) {
  const actor = validateAuthorizationIdentity(request.identity);
  const digest = userDigest(request.userCode);
  const record = await deviceStorage(execution).byUser(digest);
  if (!record || record.userCodeHash !== digest || record.status !== 'pending' || !sameServer(execution, record)
    || !isLiveDevice(record, execution.clock.now())) throw new OAuthError('invalid_request');
  await currentClient(execution, record);
  if (!isLiveDevice(record, execution.clock.now())) throw new OAuthError('invalid_request');
  return { actor, record };
}

/** A read-only preview lets the host display client, scopes, target and user code for confirmation. */
export async function verifyDevice(input: HandlerParameters<DeviceVerificationRequest>): Promise<HttpResponse> {
  const { actor, record } = await pending(input);
  return response(200, { client_id: record.clientId, resource: record.resource,
    scope: record.scopes.join(' '), confirmation: confirmation(record, actor) });
}

export async function decideDevice(input: HandlerParameters<DeviceDecisionRequest>): Promise<HttpResponse> {
  const { decision, confirmation: value } = input.request;
  if ((decision !== 'approve' && decision !== 'deny') || typeof value !== 'string' || value.length !== 64) {
    throw new OAuthError('invalid_request');
  }
  const storage = deviceStorage(input.execution);
  for (let attempt = 0; attempt < MAX_ATTEMPTS; attempt++) {
    const { actor, record } = await pending(input);
    if (!equalAuthorizationSecret(value, confirmation(record, actor))) throw new OAuthError('invalid_request');
    const changed = await storage.update({ previous: record, next: { ...record, version: randomUUID(),
      ...(decision === 'approve' ? { status: 'approved', subjectId: actor.subjectId } : { status: 'denied' }) } });
    if (changed) return response(200, {});
  }
  throw new OAuthError('invalid_request');
}
