import { randomUUID } from 'node:crypto';
import { OAuthError } from '../errors.ts';
import { hash, scopes } from '../internal.ts';
import { tokenAudience } from '../resources.ts';
import { tokenResponse } from '../token/response.ts';
import { validateClientScopes, validatePolicyScopes } from '../token/validation.ts';
import type { Client, DeviceRecord, HttpResponse, PolicyInput } from '../types.ts';
import type { FlowRuntime, RequestExecution } from '../runtime/contracts.ts';
import { DEVICE_GRANT, MAX_ATTEMPTS, SLOW_DOWN_MS } from './constants.ts';
import { deviceStorage } from './storage.ts';
import { isLiveDevice, sameServer } from './validation.ts';

/** Recheck the registration and let the host narrow the authority granted to this user. */
async function policyInput(execution: RequestExecution, record: DeviceRecord, client: Client): Promise<PolicyInput> {
  if (record.status !== 'approved' || !record.subjectId) throw new OAuthError('invalid_grant');
  validateClientScopes(client, record.scopes);
  const input: PolicyInput = Object.freeze({ client, subjectId: record.subjectId, grantType: DEVICE_GRANT,
    resource: record.resource, scopes: scopes(record.scopes), context: execution.context });
  const policy = execution.options.policy;
  if (!policy?.authorizeDevice) return input;
  const result = await policy.authorizeDevice(input);
  if (result.scopes === undefined) return input;
  const narrowed = scopes(result.scopes);
  validatePolicyScopes(input.scopes, narrowed);
  return Object.freeze({ ...input, scopes: narrowed });
}

export async function pollDevice(execution: RequestExecution, client: Client, parameters: URLSearchParams,
  flows: FlowRuntime): Promise<HttpResponse> {
  const deviceCode = parameters.get('device_code');
  if (!deviceCode || parameters.has('scope')) throw new OAuthError('invalid_request');
  const digest = hash(deviceCode);
  const storage = deviceStorage(execution);
  for (let attempt = 0; attempt < MAX_ATTEMPTS; attempt++) {
    const previous = await storage.byDevice(digest);
    if (!previous || !sameServer(execution, previous) || previous.deviceHash !== digest
      || previous.clientId !== client.id || previous.status === 'consumed') throw new OAuthError('invalid_grant');
    const now = execution.clock.now();
    if (!isLiveDevice(previous, now)) throw new OAuthError('expired_token');
    if (previous.status === 'denied') throw new OAuthError('access_denied');
    tokenAudience(parameters, execution.configuration, client, previous);
    // Compare and advance the polling deadline atomically, including after approval.
    const early = now < previous.nextPollAt;
    if (early || previous.status === 'pending') {
      const intervalMs = previous.intervalMs + (early ? SLOW_DOWN_MS : 0);
      const next = { ...previous, version: randomUUID(), intervalMs, nextPollAt: now + intervalMs };
      if (!await storage.update({ previous, next })) continue;
      throw new OAuthError(early ? 'slow_down' : 'authorization_pending');
    }
    const input = await policyInput(execution, previous, client);
    const issued = await flows.makeToken(input);
    const refresh = flows.refresh?.initial(input, issued.record);
    const consumed = await storage.update({ previous, next: { ...previous, status: 'consumed', version: randomUUID() },
      accessToken: issued.record, ...(refresh ? { refreshToken: refresh.record } : {}) });
    if (!consumed) continue;
    const output = tokenResponse(issued, refresh?.token);
    flows.emitToken(input, issued.record.issuedAt);
    return output;
  }
  throw new OAuthError('slow_down');
}
